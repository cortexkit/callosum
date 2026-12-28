//! Tells this computer's CortexKit service which computers the account has.
//!
//! A restore onto a new computer asks the person about the lost one. The plan for it comes
//! from a program that anybody can run, so the service takes the lost computer's name, and
//! what may be removed from the account, only from this report. It finds the computer by the
//! fingerprint of its device key, which a backup carries. The new computer isn't paired with
//! the lost one, so it knows no machine id for it.

use std::{sync::Arc, time::Duration};

use cortexkit_store::StoreError;
use tokio::{sync::watch, time::timeout};
use tokio_util::sync::CancellationToken;

use crate::{
    account_devices_read::shown_name,
    blocking::run_blocking,
    store::{FedStore, RegistryAccountDeviceList},
};

/// The pause before the next try after the service didn't answer.
const RETRY: Duration = Duration::from_secs(5);
/// The list is read again after this time even if nothing signalled a change.
const BACKSTOP: Duration = Duration::from_secs(300);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComputerSeen {
    /// The device's X25519 public key, in lowercase hex.
    pub account_device: String,
    pub fingerprint: String,
    pub name: Option<String>,
    /// The entry with the key that this computer has now. The service never removes it.
    pub this_computer: bool,
}

/// The computers of the account that this computer is signed in to. Without a list that the
/// account service signed, it's empty and names no account, and the service forgets what it
/// heard before.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ComputersSeen {
    pub account_id: Option<String>,
    pub computers: Vec<ComputerSeen>,
}

#[derive(Debug)]
pub enum SeenError {
    /// The service took no notice, for example because it's too old to know the report.
    Refused(String),
    Unanswered(String),
}

#[async_trait::async_trait]
pub trait ComputersSeenService: Send + Sync {
    async fn computers_seen(&self, seen: &ComputersSeen) -> Result<(), SeenError>;
}

fn computers_of(
    list: RegistryAccountDeviceList,
    system_name: fn() -> Option<String>,
) -> ComputersSeen {
    let account_id = list.account_id.filter(|_| list.signed_in && list.synced);
    if account_id.is_none() {
        return ComputersSeen::default();
    }
    let mut computers: Vec<_> = list
        .devices
        .iter()
        .filter(|device| device.serves || device.this_computer)
        .map(|device| ComputerSeen {
            account_device: device.public_key.to_hex(),
            fingerprint: device.public_key.fingerprint(),
            name: shown_name(device, system_name),
            this_computer: device.this_computer,
        })
        .collect();
    computers.sort_unstable_by(|a, b| a.account_device.cmp(&b.account_device));
    ComputersSeen {
        account_id,
        computers,
    }
}

/// Report the account's computers now, after each new registration with the service, and
/// whenever they change.
pub async fn report_to_service(
    store: Arc<FedStore>,
    service: &dyn ComputersSeenService,
    registrations: watch::Receiver<u64>,
    system_name: fn() -> Option<String>,
    shutdown: CancellationToken,
) {
    let changes = store.management_signals.subscribe_pairing();
    let read = move || store.registry_account_devices();
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {},
        () = report(read, service, registrations, changes, system_name) => {},
    }
}

async fn report<R>(
    read: R,
    service: &dyn ComputersSeenService,
    mut registrations: watch::Receiver<u64>,
    mut changes: watch::Receiver<u64>,
    system_name: fn() -> Option<String>,
) where
    R: Fn() -> Result<RegistryAccountDeviceList, StoreError> + Clone + Send + 'static,
{
    // What the service answered to, and in which registration.
    let mut heard: Option<(u64, ComputersSeen)> = None;
    loop {
        let registration = *registrations.borrow_and_update();
        changes.borrow_and_update();
        let read = read.clone();
        let list = run_blocking("read the account's computers for the service", read).await;
        let wait = match list {
            Ok(Ok(list)) => {
                let now = (registration, computers_of(list, system_name));
                if heard.as_ref() == Some(&now) {
                    BACKSTOP
                } else {
                    match service.computers_seen(&now.1).await {
                        Err(SeenError::Unanswered(error)) => {
                            tracing::debug!(target: "callosum", error,
                                "could not tell the service which computers the account has");
                            RETRY
                        }
                        answer => {
                            // The same report would be refused again.
                            if let Err(SeenError::Refused(code)) = answer {
                                tracing::debug!(target: "callosum", code,
                                    "the service doesn't take the account's computers");
                            }
                            heard = Some(now);
                            BACKSTOP
                        }
                    }
                }
            }
            failed => {
                let error = match failed {
                    Ok(Err(error)) => error.to_string(),
                    Err(error) => error.to_string(),
                    Ok(Ok(_)) => unreachable!(),
                };
                tracing::debug!(target: "callosum", error,
                    "could not read the account's computers for the service");
                RETRY
            }
        };
        let signalled = async {
            tokio::select! {
                changed = registrations.changed() => changed,
                changed = changes.changed() => changed,
            }
        };
        if let Ok(Err(_)) = timeout(wait, signalled).await {
            return;
        }
    }
}

#[cfg(test)]
#[path = "computers_seen_tests.rs"]
mod tests;

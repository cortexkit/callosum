//! When a guard may hear that it has all records.
//!
//! `fleet.records_caught_up` lets a guard's permissions count again after a pause, so it has to
//! mean that nothing which was taken away elsewhere can still be missing here. While this
//! computer stands outside the shared permissions nothing is said. After its return a reading of
//! the record bucket (a "cut" in this module) counts only if it can have what the other
//! computers did meanwhile. This computer's own hub is as old as its removal, so by itself it
//! can't.

use std::{sync::Arc, time::Duration};

use super::{FleetCarrier, HubLink};
use crate::{
    blocking::run_blocking,
    store::{ConnectedHub, SharedStanding},
};

/// How often a cut looks again at what holds back "caught up" after a return: the account's
/// device list and the computers that are connected can change without a signal.
const CHECK_CATCHING_UP: Duration = Duration::from_secs(5);
/// The same while this computer stands outside. The return itself comes with a signal.
const CHECK_OUTSIDE: Duration = Duration::from_secs(60);
/// How long a returned computer waits before people are told what it waits for.
const TELL_PEOPLE_AFTER_MS: u64 = 10 * 60 * 1000;

const WAITS_FOR_OTHERS: &str = "This computer was away from your account. Permissions for all your computers count here again when it's joined with your other computers.";

/// What a cut stands on, taken before it begins and again before each step that relies on it.
#[derive(Clone, Debug, PartialEq)]
pub(super) struct Footing {
    pub link: Option<HubLink>,
    pub standing: SharedStanding,
}

impl Footing {
    fn nonce(&self) -> Option<&str> {
        let state = self.standing.catching_up.as_ref()?;
        Some(&state.nonce)
    }

    /// Whether a cut that began on this footing can go on, given how things are now. If not, a
    /// fresh one has to begin: guards that already heard "caught up" have to hear it again after
    /// a return, and a cut of one hub says nothing about another one.
    pub(super) fn carries(&self, now: &Self) -> bool {
        self.standing.outside == now.standing.outside
            && self.nonce() == now.nonce()
            && (now.nonce().is_none() || self.standing.hub == now.standing.hub)
    }

    /// Whether the guards that answered a cut which began on this footing may hear that they
    /// have all records, given how things are now.
    pub(super) fn allows_caught_up(&self, now: &Self) -> bool {
        if !self.carries(now) || now.standing.outside {
            return false;
        }
        now.nonce().is_none()
            || match now.standing.hub {
                ConnectedHub::Another => true,
                ConnectedHub::Own => now.standing.only_computer,
                ConnectedHub::Unknown => false,
            }
    }

    /// When to look again even if nothing else happens.
    pub(super) fn next_check(&self) -> Option<Duration> {
        if self.standing.outside {
            Some(CHECK_OUTSIDE)
        } else {
            self.nonce().map(|_| CHECK_CATCHING_UP)
        }
    }

    /// The catching up that ends once every guard has heard "caught up" from this cut.
    pub(super) fn to_finish(&self) -> Option<String> {
        self.nonce().map(str::to_owned)
    }

    pub(super) fn finished(&mut self) {
        self.standing.catching_up = None;
        self.standing.only_computer = false;
    }
}

impl FleetCarrier {
    /// Reads the store, so call it from a blocking thread.
    pub(super) fn footing(&self, link: Option<HubLink>) -> Result<Footing, String> {
        let hub = link.as_ref().and_then(|link| link.hub.as_deref());
        let standing = self
            .store
            .shared_standing(hub)
            .map_err(|error| error.to_string())?;
        Ok(Footing { link, standing })
    }

    pub(super) async fn read_footing(
        self: &Arc<Self>,
        link: Option<HubLink>,
    ) -> Result<Footing, String> {
        let carrier = self.clone();
        run_blocking("standing of shared permissions", move || {
            carrier.footing(link)
        })
        .await
        .map_err(|error| error.to_string())?
    }

    /// One line for people if this computer has waited for its other computers for a while. That
    /// isn't a fault: the person took it out of the account and brought it back.
    pub async fn waits_for_other_computers(self: &Arc<Self>) -> Option<&'static str> {
        let lease = self.active()?;
        let link = self.bucket.as_ref()?.link(&lease.id);
        let standing = self.read_footing(link).await.ok()?.standing;
        let since = standing.catching_up?.since_ms;
        let waits = standing.hub != ConnectedHub::Another
            && !standing.only_computer
            && fed_core::time::now_ms().saturating_sub(since) >= TELL_PEOPLE_AFTER_MS;
        waits.then_some(WAITS_FOR_OTHERS)
    }
}

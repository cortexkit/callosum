//! What the connection to the account service says about adding a computer by code.

use tokio::sync::watch;

/// Where the account service's last word is saved: the account that may add computers by
/// code, or `null`. It stands until the first connection after a start, which can take a while
/// without a network. Without it, apps would hide the page from somebody who may use it.
pub const SAVED_OFFER: &str = "account_adds_by_code";

/// From the service's own messages, so that an Alfonso that is open all day doesn't make
/// this computer ask the service again and again.
#[derive(Default)]
pub struct AccountAdds(watch::Sender<Adds>);

#[derive(Clone, Default)]
pub struct Adds {
    account: String,
    offered: bool,
    revision: u64,
}

impl Adds {
    /// Whether the account may add computers by code, as the last connection said it.
    /// The service makes all connections anew when that changes. `None` before this
    /// account's first connection since the start.
    pub fn offered_to(&self, account: &str) -> Option<bool> {
        (self.account == account).then_some(self.offered)
    }

    /// Grows whenever the account's list of additions can have changed.
    pub fn revision(&self) -> u64 {
        self.revision
    }
}

impl AccountAdds {
    pub fn connected(&self, account: &str, offered: bool) {
        self.0.send_modify(|adds| {
            account.clone_into(&mut adds.account);
            adds.offered = offered;
            adds.revision += 1;
        });
    }

    pub fn changed(&self) {
        self.0.send_modify(|adds| adds.revision += 1);
    }

    pub fn read(&self) -> Adds {
        self.0.borrow().clone()
    }

    pub fn subscribe(&self) -> watch::Receiver<Adds> {
        self.0.subscribe()
    }
}

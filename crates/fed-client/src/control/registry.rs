use super::*;
use fed_core::rdv::RegistryChange;

use crate::{ClientStore, StoreError};

/// A verified change to an account's signed rendezvous registry.
///
/// A snapshot replaces the previous view. The exceptions in its retained set
/// are peers the service still listed but whose rows did not fit protocol caps.
///
/// ```compile_fail
/// use cortexkit_fed_client::control::RegistryUpdate;
/// let _ = RegistryUpdate::Snapshot {
///     server_seq: 1,
///     rows: Vec::new(),
///     retained: Default::default(),
/// };
/// ```
#[derive(Debug)]
pub struct RegistryUpdate(RegistryUpdateView, Option<bool>);

impl RegistryUpdate {
    pub(crate) fn verified(view: RegistryUpdateView) -> Self {
        Self(view, None)
    }

    pub(crate) fn verified_tombstone(
        record: LocalTombstoneRecord,
        removal_self: Option<bool>,
    ) -> Self {
        Self(RegistryUpdateView::Tombstone(record), removal_self)
    }

    /// Whether the removed device requested its own removal, if the verified
    /// tombstone says. This is absent for all other updates.
    pub fn removal_self(&self) -> Option<bool> {
        self.1
    }

    /// Inspect the contents after the engine verifies the update.
    pub fn into_view(self) -> RegistryUpdateView {
        self.0
    }
}

/// The contents of a registry update, without proof of verification.
#[derive(Debug)]
pub enum RegistryUpdateView {
    /// Replace the durable registry in one transaction.
    Snapshot {
        /// Sequence of the authoritative snapshot.
        server_seq: u64,
        /// The rows accepted by the wire parser.
        rows: Vec<RegistryRow>,
        /// Peers whose oversized rows were omitted by the wire parser.
        retained: HashSet<PublicKey>,
    },
    /// Apply one change to a device row.
    Delta {
        /// Sequence of the authoritative delta.
        server_seq: u64,
        /// The registry event kind.
        change: RegistryChange,
        /// The device described by the event.
        row: RegistryRow,
    },
    /// Record a revocation before acknowledging it to the service.
    Tombstone(LocalTombstoneRecord),
}

/// Synchronous registry storage adjunct to [`ClientStore`]. The control
/// engine never treats a registry row as a pairing pin.
pub trait RegistryStore: ClientStore {
    /// Apply an authenticated change durably before returning success. A
    /// snapshot must be atomic. A tombstone can contradict one that is already
    /// stored for the same key and `generation`. Keep the stored one then, and
    /// return success only if the computer stays as removed as it was: the
    /// library acknowledges the tombstone, and the service won't send it again.
    ///
    /// # When the account removes a computer
    ///
    /// A [`RegistryUpdateView::Tombstone`] says that the account removed a
    /// computer. From then on [`ClientStore::is_tombstoned`] is true for its
    /// key, and a late or replayed row must not change that.
    ///
    /// Such a removal also **ends the saved pairing for good**. In the same
    /// transaction, delete the computer's saved key, its machine name and an
    /// unfinished pairing with it. The computer forgets its paired devices when
    /// it is removed, so a key that stays saved leads to a computer that
    /// doesn't know this device, and pairing with several computers leaves it
    /// out as already paired.
    ///
    /// Keep the send log and the poisons of that computer. A change that is
    /// still open may have run, and must never turn into "didn't run".
    ///
    /// A removed computer can join the account again with the same key. A row
    /// with `reenrolled_after_tombstone` lifts the removal if its
    /// `supersession_generation` is higher than the one of every tombstone
    /// stored for the key; a tombstone without that number is final. Lifting it
    /// makes the computer available for pairing again and restores nothing: the
    /// person pairs again.
    ///
    /// Two orders of arrival need care:
    ///
    /// - The service sends a tombstone again until it is acknowledged. One that
    ///   is already stored (same key and `generation`) changes nothing, because
    ///   the person may have paired again in the meantime.
    /// - A device that was offline can get the new row first and the older
    ///   tombstone after it. The tombstone still ends the pairing, but the
    ///   computer isn't removed any more. A pairing made between the two is
    ///   ended as well; the person then pairs once more.
    ///
    /// # When the person changes the account
    ///
    /// A device can keep its key and its store when the person signs in to
    /// another account, and so can the computers. Every account's service
    /// counts `generation` and `supersession_generation` itself, from 1, so
    /// **never compare the numbers of two accounts**. Save with a computer's
    /// removals and lineage numbers which `account_binding` they came under.
    /// When a row or a tombstone names the computer under another binding, first
    /// forget those of the old one, in the same transaction:
    ///
    /// - A removal in the old account ends. The saved pairing doesn't come back.
    /// - The first tombstone of the new account is a new one, also if it has the
    ///   `generation` of a forgotten one.
    /// - A tombstone without `supersession_generation` is final in every
    ///   account, so keep it.
    ///
    /// A computer that nothing under the new binding names stays as it was. The
    /// library ends the old account's connection before it applies anything of
    /// the new one, if the app reports the new sign-in with
    /// [`ControlCredentials::enrollment_changes`].
    fn apply_registry(
        &self,
        account_binding: &str,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), StoreError>;

    /// Read the current durable row for a peer under this account binding,
    /// never the row of another account. Refuse if its authority cannot be
    /// established, including on a tombstone lookup error.
    fn registry_row(
        &self,
        account_binding: &str,
        peer: PublicKey,
    ) -> Result<Option<RegistryRow>, StoreError>;
}

/// Durable registry operations for a rendezvous control connection. An async
/// caller never invokes the synchronous store directly.
pub struct RegistryMirror<S> {
    store: Arc<S>,
}

impl<S: RegistryStore> RegistryMirror<S> {
    /// Commit an already authenticated registry update on the blocking pool.
    pub(crate) async fn apply(
        &self,
        account_binding: String,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        self.commit(
            move |store| store.apply_registry(&account_binding, local_key, update),
            || {},
        )
        .await?
        .map_err(ControlError::Store)
    }

    /// Read the persisted registry row. A tombstoned peer is not returned,
    /// and a lookup error is reported rather than treated as an absent tombstone.
    pub async fn row(
        &self,
        account_binding: String,
        peer: PublicKey,
    ) -> Result<Option<RegistryRow>, ControlError> {
        let store = Arc::clone(&self.store);
        blocking_control_unit(move || {
            if store.is_tombstoned(peer)? {
                return Ok(None);
            }
            store.registry_row(&account_binding, peer)
        })
        .await?
        .map_err(ControlError::Store)
    }
}

impl<S: ClientStore> RegistryMirror<S> {
    /// Use this store for the account's durable registry.
    pub fn new(store: Arc<S>) -> Self {
        Self { store }
    }

    /// Execute a serving integration's prepared registry transaction and
    /// publication. Capture any required lifecycle guard in the operation so
    /// it remains held until both steps finish on the blocking pool.
    /// Trusted host only: this bypasses admission.
    #[cfg(feature = "daemon-host")]
    pub async fn commit_prepared<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Arc<S>) -> T + Send + 'static,
        on_panic: impl FnOnce() + Send + 'static,
    ) -> Result<T, ControlError> {
        self.commit(operation, on_panic).await
    }

    async fn commit<T: Send + 'static>(
        &self,
        operation: impl FnOnce(Arc<S>) -> T + Send + 'static,
        on_panic: impl FnOnce() + Send + 'static,
    ) -> Result<T, ControlError> {
        let store = Arc::clone(&self.store);
        let dispatch = tracing::dispatcher::get_default(Clone::clone);
        let span = tracing::Span::current();
        blocking_control_unit(move || {
            tracing::dispatcher::with_default(&dispatch, || {
                let _entered = span.enter();
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| operation(store))) {
                    Ok(result) => result,
                    Err(panic) => {
                        // The worker may have committed before it panicked; a
                        // dropped waiter cannot be responsible for fencing it.
                        on_panic();
                        std::panic::resume_unwind(panic);
                    }
                }
            })
        })
        .await
    }
}

#[async_trait]
impl<S: RegistryStore> ControlHooks for RegistryMirror<S> {
    type Candidates = ();

    async fn apply_registry(
        &self,
        account_binding: Option<&str>,
        local_key: PublicKey,
        update: RegistryUpdate,
    ) -> Result<(), ControlError> {
        let binding = account_binding.ok_or_else(|| {
            ControlError::Protocol("registry update before authenticated account binding".into())
        })?;
        self.apply(binding.to_owned(), local_key, update).await
    }

    async fn before_relay_open(&self, peer: PublicKey) -> Result<(), RelayControlError> {
        let store = Arc::clone(&self.store);
        match blocking_control_unit(move || store.is_tombstoned(peer)).await {
            Ok(Ok(false)) => Ok(()),
            _ => Err(RelayControlError::AdmissionRefused),
        }
    }
}

/// Compute the durable registry binding for an account and its pinned signing
/// key. The binding is lower-case BLAKE3 hex of the JSON tuple `(account, pin)`.
pub fn account_binding_for_pin(account: &str, pin: &AccountSigningKeyPin) -> String {
    let identity = serde_json::to_vec(&(account, pin)).expect("string tuple serializes");
    blake3::hash(&identity).to_hex().to_string()
}

pub(super) fn qr_binding_for_account(credential: &ControlCredential, account: &str) -> String {
    #[cfg(feature = "test-probes")]
    QR_BINDING_COMPUTATIONS.with(|count| count.set(count.get() + 1));
    account_binding_for_pin(account, &credential.account_signing_key)
}

#[cfg(feature = "test-probes")]
thread_local! {
    pub static QR_BINDING_COMPUTATIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

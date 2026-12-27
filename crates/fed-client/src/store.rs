//! Synchronous persistence required by the federation client.

use std::error::Error;
use std::fmt;

use fed_core::{
    cpair::MachineId,
    frame::{EffectRef, MAX_CONFIRMED_RANGES},
    identity::PublicKey,
    rdv::AccountSigningKeyPin,
};
use sha2::{Digest, Sha256};

/// A persistence operation could not establish its requested result.
#[derive(Debug)]
pub enum StoreError {
    /// The backend refused or failed the operation.
    Backend(Box<dyn Error + Send + Sync>),
    /// The backend does not permit this operation.
    Unsupported,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Backend(error) => write!(f, "{error}"),
            Self::Unsupported => f.write_str("store operation is not supported"),
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Backend(error) => Some(error.as_ref()),
            Self::Unsupported => None,
        }
    }
}

/// Synchronous custody of the rendezvous bearer and its account pin. The client
/// invokes these methods on the blocking pool, never on a session reader.
/// If the bearer and pin live in separate stores, bind each newly written
/// bearer to its account and pin with [`credential_pin_digest`]. Recheck the
/// binding before using a loaded bearer so an interrupted sign-in cannot pair
/// it with a different account or key. Accept unbound legacy records until the
/// next bearer write upgrades them.
pub trait CredentialStore: Send + Sync + 'static {
    /// An exchange with copy information and a completed key proof succeeded.
    /// The host may use this to report that the account heard its copy number.
    fn account_contact_succeeded(&self) {}

    /// Whether a staged enrollment suppresses renewal for this identity.
    fn renewal_blocked(&self) -> Result<bool, StoreError> {
        Ok(false)
    }

    /// Read the active bearer for a renewal check.
    fn renewal_token(&self) -> Result<String, StoreError>;

    /// Read the account-signing key pinned on first use for the active account. `None`
    /// means no readable account and pin have been established together.
    fn account_pin(&self) -> Result<Option<(String, AccountSigningKeyPin)>, StoreError>;

    /// Publish the bearer and account pin as a single sign-in. Other readers
    /// must not observe half of a sign-in; an acknowledged sign-in is durable.
    fn publish_sign_in(&self, token: String, pin: AccountSigningKeyPin) -> Result<(), StoreError>;

    /// Replace only the matching active bearer and keep its public metadata.
    /// `Ok(false)` means a different login won. On a persistence failure after
    /// accepting the replacement, retain that exact token for `persist_renewal`.
    /// `Ok(true)` acknowledges a durable replacement.
    fn renew(&self, expected: &str, replacement: String) -> Result<bool, StoreError>;

    /// Durably finish an accepted replacement whose preceding persist failed.
    /// A superseding login discards that pending replacement.
    fn persist_renewal(&self) -> Result<(), StoreError>;
}

/// Bind a stored bearer to the account and signing-key pin that accompanied it.
/// The digest is lower-case SHA-256 hex over the `ck-callosum-token-pin/v1`
/// domain tag, account ID, key ID and pinned public-key hex, in that order.
/// Each field is its UTF-8 bytes prefixed with a big-endian 64-bit byte length.
pub fn credential_pin_digest(account: &str, pin: &AccountSigningKeyPin) -> String {
    let mut digest = Sha256::new();
    for field in [
        "ck-callosum-token-pin/v1",
        account,
        &pin.key_id,
        &pin.ed25519_pubkey_hex,
    ] {
        digest.update((field.len() as u64).to_be_bytes());
        digest.update(field.as_bytes());
    }
    hex::encode(digest.finalize())
}

/// The durable identity of the local store, advertised in hello.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreIdentity {
    /// The origin incarnation in which this store allocates effect sequences.
    /// A random UUID in lowercase with its dashes; computers refuse another form.
    pub incarnation: String,
    /// The local ledger epoch. This is never the destination's ledger epoch.
    pub ledger_epoch: String,
}

/// The destination identity facts from the authenticated, negotiated session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEpoch {
    /// The destination's static-key fingerprint.
    pub fingerprint: String,
    /// The destination's advertised incarnation.
    pub incarnation: String,
    /// The destination's advertised ledger epoch.
    pub ledger_epoch: String,
}

/// Durable send-log fields needed to recover or deliver an earlier mutation.
#[derive(Debug, Clone)]
pub struct SendLogRow {
    /// The local incarnation of the effect.
    pub incarnation: String,
    /// The effect sequence within that incarnation.
    pub seq: u64,
    /// The destination incarnation captured before transmission, if known.
    pub peer_incarnation: Option<String>,
    /// The destination ledger epoch captured before transmission, if known.
    pub peer_ledger_epoch: Option<String>,
    /// The row's durable send or settlement state.
    pub state: SendLogState,
}

/// The state of a mutation in the origin send log.
#[derive(Debug, Clone)]
pub enum SendLogState {
    /// No terminal has been durably recorded.
    Unsettled,
    /// An outcome is known; its body may have been compacted after delivery.
    Recorded {
        /// The wire terminal kind as stored by the backend.
        kind: Option<String>,
        /// The saved terminal bytes, if still retained.
        body: Option<Vec<u8>>,
        /// Whether the saved bytes were declared binary.
        binary: bool,
    },
    /// There is proof that dispatch did not happen.
    NotSent,
    /// Dispatch cannot safely be ruled out.
    Ambiguous,
}

/// Result of a conditional durable settlement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettlementTransition {
    /// The terminal is now durably recorded.
    Applied,
    /// The same terminal was already durably recorded; nothing was overwritten.
    AlreadyTerminal,
    /// No row exists, or a different terminal won. Nothing was overwritten.
    Conflict,
}

/// A terminal state that does not carry an outcome body.
#[derive(Debug, Clone, Copy)]
pub enum UnrecordedSettlement {
    /// One of the protocol's proofs rules out dispatch.
    NotSent,
    /// The peer might have dispatched the mutation.
    Ambiguous,
}

/// Persistence for origin effects, local hello state, and peer pins.
///
/// Methods are synchronous and may block. The client invokes them on the
/// blocking pool. A backend that acknowledges a write before it is durable
/// breaks exactly-once. A read must not report uncommitted data, and must
/// return an error when its result cannot be established.
///
/// # One store belongs to one device key
///
/// Computers keep what a device sent under the device's static key. If a device
/// gets a new key, its first question about an old change finds nothing there,
/// which reads as "this never ran" although it may have run. So when the device
/// key is replaced or deleted, also when a person signs out and in again, start
/// with an empty store and a new [`Self::local_identity`]. Delete the store
/// before the key: an old store must never meet a new key, also not after a
/// crash in between. Tell the person first about changes whose outcome is
/// still open; nobody can find it out afterwards.
///
/// # Can your store come back from a backup?
///
/// A computer remembers the outcome of a change under the device key, the
/// incarnation and the number of the change. If a person brings an older copy
/// of the store back, the app gives out numbers that it had used after the
/// copy was made. Under the same incarnation, a computer then takes a new change
/// for the old one with that number: it doesn't run it, and answers with the old
/// outcome. The person reads "deleted", and nothing was deleted. A store can't
/// see that it is an older copy, so decide which of the two forms yours has:
///
/// - **It can come back.** The files lie where a backup, a system restore, a
///   synchronised folder or a person who copies a folder reaches them, together
///   with the device key or while the key stays on the device. This is the normal
///   case on a desktop computer, and what to choose if you aren't sure. Such a
///   store makes a new incarnation each time it is opened, and saves it before
///   [`Self::local_identity`] returns it. Open changes keep the incarnation that
///   their rows hold. The store also implements [`Self::earlier_watermarks`]:
///   without it the computer keeps every change of an earlier start, until it
///   refuses all new ones. Test it with `store_tests!(RestorableClientStore, …)`.
/// - **It never comes back.** The system keeps the files out of every backup and
///   every move to a new device, and nobody else can reach them: on iOS a file
///   with `isExcludedFromBackup`, on Android a file that both sections of the
///   data extraction rules exclude. Such a store may keep one incarnation for
///   good. Test it with `store_tests!(ClientStore, …)`.
///
/// # What a store may forget
///
/// - The body of an outcome, one hour after it was settled, if no earlier
///   change for the same computer is still open. A store may also leave the body
///   of chosen operations out from the start, for example of answers that must
///   not reach the disk. It still needs to tell the same outcome from another
///   one, so keep the kind and a digest of the body. A caller gets its answer
///   from memory. Only if the connection ends between saving an answer and
///   giving it out, the caller hears
///   [`UnknownCause::AnswerLeftOut`](crate::UnknownCause::AnswerLeftOut)
///   instead: the change ran, and its answer is gone.
/// - The whole row under the same condition, except two for each computer: the
///   highest recorded change of each ledger epoch, which
///   [`Self::recorded_sentinel`] needs, and the highest settled change of each
///   incarnation, which [`Self::settled_watermark`] and
///   [`Self::earlier_watermarks`] need. Epochs other than the newest can go
///   after 30 days, and incarnations before the newest 65 at once.
/// - Never an open change or a poisoned epoch.
///
/// A device's clock can jump, so measure the hour so that a jump can't shorten
/// it. For example, keep everything settled since the store was opened until an
/// hour has passed on [`std::time::Instant`]. A caller may still be waiting for
/// that outcome. If the row is gone, the caller hears that the outcome is
/// unknown, although the store knew it.
pub trait ClientStore: Send + Sync + 'static {
    /// Read the persisted incarnation and local ledger epoch together. If the
    /// store is new, both values must be durable before they are returned.
    ///
    /// The values stay the same while the store is open. Whether they are the
    /// same after a reopen depends on the store; see "Can your store come back
    /// from a backup?" above.
    fn local_identity(&self) -> Result<StoreIdentity, StoreError>;

    /// Allocate a unique, increasing sequence in the local incarnation. The
    /// allocation is durable before success, even if no intent uses it.
    ///
    /// Gaps are fine, so a store may durably reserve a block of numbers and
    /// give them out from memory. After a reopen it goes on behind the block,
    /// also if the incarnation is a new one, because [`Self::unsettled`] sorts
    /// the changes of all incarnations by number.
    ///
    /// The library saves the intent of a change before it takes the number of the
    /// next change. A number alone says nothing, because reads take numbers, too,
    /// and never get a row.
    fn next_sequence(&self) -> Result<u64, StoreError>;

    /// Allocate the next catalog generation for this incarnation. It must be
    /// durable before success; reopening the store must not reuse it. A store
    /// may reserve blocks as for [`Self::next_sequence`].
    fn next_catalog_generation(&self) -> Result<u64, StoreError>;

    /// Atomically record the intent and both destination hello facts. Success
    /// must mean all of them are durable before any mutation write can begin.
    fn record_intent(
        &self,
        peer: &PeerEpoch,
        effect: &EffectRef,
        module: &str,
        name: &str,
    ) -> Result<(), StoreError>;

    /// Read one durable row by its effect identity.
    fn effect(&self, effect: &EffectRef) -> Result<Option<SendLogRow>, StoreError>;

    /// Read the destination's durable unsettled rows in effect order.
    fn unsettled(&self, peer: &str) -> Result<Vec<SendLogRow>, StoreError>;

    /// Check for any durable unsettled row without loading its body.
    fn has_unsettled(&self, peer: &str) -> Result<bool, StoreError>;

    /// Read the identity of the highest durably recorded row for this peer and
    /// epoch. A complete miss for this effect at the same epoch proves that the
    /// destination's ledger lost a known outcome; its body is not needed.
    fn recorded_sentinel(&self, peer: &str, epoch: &str) -> Result<Option<EffectRef>, StoreError>;

    /// Durably record an outcome before acknowledging it. Never replace a
    /// different terminal that already won, even if its body was compacted.
    fn settle_recorded(
        &self,
        effect: &EffectRef,
        kind: fed_core::frame::CallFrameKind,
        body: &[u8],
        binary: bool,
    ) -> Result<SettlementTransition, StoreError>;

    /// Durably settle an effect as not sent or ambiguous before acknowledging
    /// it. Never replace a different terminal that already won.
    fn settle_without_outcome(
        &self,
        effect: &EffectRef,
        state: UnrecordedSettlement,
    ) -> Result<SettlementTransition, StoreError>;

    /// Durably and idempotently poison `(peer, epoch)` before returning success.
    /// The poison survives reopen; there is no in-process clear operation.
    fn poison_epoch(&self, peer: &str, epoch: &str, reason: &str) -> Result<(), StoreError>;

    /// Read the durable poison for this peer and epoch. An uncertain result must
    /// not be reported as unpoisoned.
    fn is_epoch_poisoned(&self, peer: &str, epoch: &str) -> Result<bool, StoreError>;

    /// Read the highest durably settled effect before the first unsettled one,
    /// among those of the incarnation that [`Self::local_identity`] gives.
    /// Go by the saved rows alone, never by the numbers that were given out.
    /// The client fences publication when the connected epoch is poisoned;
    /// callers must not advertise an unfenced value to such a session.
    fn settled_watermark(&self, peer: &str) -> Result<Option<EffectRef>, StoreError>;

    /// The same for each earlier incarnation of this store that has one, the
    /// newest incarnation first. The library uses at most 64.
    ///
    /// The computer keeps a change until it hears that its outcome is settled
    /// here. The last ones before the app ended are often not reported any more,
    /// so the library tells the computer again at the start of each connection.
    ///
    /// A store that keeps one incarnation for good has nothing to return, which
    /// is what the default does.
    fn earlier_watermarks(&self, _peer: &str) -> Result<Vec<EffectRef>, StoreError> {
        Ok(Vec::new())
    }

    /// Read the durable pin for an authenticated static key. Lookup failure is
    /// not a negative result and must refuse admission. When the account removes
    /// a computer, its pin goes for good, also if the removal is lifted later.
    fn is_pinned(&self, peer: PublicKey) -> Result<bool, StoreError>;

    /// The machine name bound to this peer's current pin, if any: from the
    /// pairing, or else from [`Self::keep_first_machine_id`]. It is not an
    /// admission check. Each computer names itself, so if two pins have the
    /// same id, show the id and neither computer's name.
    fn peer_machine_id(&self, _peer: PublicKey) -> Result<Option<MachineId>, StoreError> {
        Ok(None)
    }

    /// Bind the machine name in a computer's hello to its pin, because the
    /// pairing had none: a pairing by QR code can't carry one. In one
    /// transaction, do so only if the computer is pinned and has no name yet,
    /// and otherwise change nothing. A name is never replaced, so that a
    /// computer can't take another one's name later. The next pairing starts
    /// without one again. The default keeps none.
    fn keep_first_machine_id(&self, _peer: PublicKey, _id: &MachineId) -> Result<(), StoreError> {
        Ok(())
    }

    /// Read whether the account has removed this static key, and no newer
    /// enrollment has lifted the removal. Lookup failure must refuse admission.
    fn is_tombstoned(&self, peer: PublicKey) -> Result<bool, StoreError>;

    /// Durably publish an already-authorized pin before success. A backend may
    /// refuse if it requires its own pairing transaction to grant peer trust.
    fn pin_peer(&self, peer: PublicKey) -> Result<(), StoreError>;
}

/// Read the durable settlement prefix that may be advertised to this peer at
/// its current epoch. A poisoned epoch has no publishable watermark.
/// This synchronous helper must run on the blocking pool in an async host.
pub fn read_epoch_watermark<S: ClientStore>(
    store: &S,
    peer: &str,
    epoch: &str,
) -> Result<Option<EffectRef>, StoreError> {
    // Read the prefix first: a concurrent recovery might publish its
    // poison and settle another row while this read is running.
    let watermark = store.settled_watermark(peer)?;
    if store.is_epoch_poisoned(peer, epoch)? {
        return Ok(None);
    }
    Ok(watermark)
}

/// Read the settled prefixes of earlier incarnations under the same condition as
/// [`read_epoch_watermark`], the newest ones and no more than one frame carries.
pub(crate) fn read_earlier_watermarks<S: ClientStore>(
    store: &S,
    peer: &str,
    epoch: &str,
) -> Result<Vec<EffectRef>, StoreError> {
    let mut watermarks = store.earlier_watermarks(peer)?;
    watermarks.truncate(MAX_CONFIRMED_RANGES);
    if store.is_epoch_poisoned(peer, epoch)? {
        return Ok(Vec::new());
    }
    Ok(watermarks)
}

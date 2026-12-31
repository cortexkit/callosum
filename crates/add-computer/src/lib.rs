#![forbid(unsafe_code)]
#![deny(missing_docs)]
//! The one-code exchange for adding a computer to a CortexKit account.
//!
//! This crate uses system randomness but has no service client, storage or
//! clock. Applications must enforce the request and receipt deadlines, durably
//! count guesses before they can be used, check account membership and build
//! proofs, and save an approval before acknowledging it. Retries at the service
//! must carry the same bytes rather than running a step again.
//!
//! ```
//! use cortexkit_add_computer::*;
//!
//! # fn main() -> Result<(), Error> {
//! let request = "01J00000000000000000000001";
//! let (new, m0) = NewComputer::start(request)?;
//! // The service assigns finder 4711; use the test code directly in this example.
//! let code = new.code("4711")?;
//! let entered = Entered::typed(code.typed.as_str())?;
//! let (phone, m1) = Approver::begin(entered, request, &m0)?;
//! drop(code);
//! let about = AboutNewComputer {
//!     device_key: "11".repeat(32), ed25519: "22".repeat(32),
//!     machine_id: "33".repeat(16), machine_key: "44".repeat(32),
//!     name: "Test Mac".into(), platform: Platform::Macos, member: None,
//! };
//! let (new, m2) = new.answer(&m1, &about)?;
//! let (phone, shown) = phone.read(&m2)?;
//! assert_eq!(shown.name, "Test Mac");
//! // In production the person sees the exact computers named in this approval.
//! let approval = Approval {
//!     approval_id: Approval::random_id(),
//!     account: Account { id: "01J00000000000000000000002".into(),
//!         key_id: "key-1".into(), public_key: "55".repeat(32) },
//!     approver: ApprovingDevice { device_key: "66".repeat(32),
//!         ed25519: "77".repeat(32), class: ApproverClass::Phone,
//!         name: "Test Phone".into(), machine_id: None },
//!     computers: vec![PairedComputer { device_key: "88".repeat(32),
//!         machine_id: "99".repeat(16), name: "Test Peer".into() }],
//!     replaces: None, effective_after_ms: 600_000, proof: None,
//! };
//! let (phone, m3) = phone.approve(&approval)?;
//! let Decided::Add(pending, new) = new.read(&m3)? else { unreachable!() };
//! assert_eq!(pending, approval);
//! // Save `pending` durably as waiting before sending `stored` in an app.
//! let m4 = new.stored();
//! let Receipt::Stored(stored) = phone.read(&m4)? else { unreachable!() };
//! let statement = Statement::new(&stored, vec![Recipient {
//!     device_key: "88".repeat(32), pairing_id: "pair:1".into(),
//! }], 1_798_740_799_000, 1_798_999_999_000)?;
//! // Now approve at the service and sign statement.text() with the hardware key.
//! assert_eq!(statement.claims().request, request);
//! # Ok(())
//! # }
//! ```

mod code;
mod cpace;
mod exchange;
mod payload;
mod statement;
mod wire;

pub use code::{Code, CodeKind, CodeText, Entered};
pub use exchange::{
    run_of, Approver, AwaitDecision, AwaitPerson, AwaitReceipt, AwaitStored, Decided, NewComputer,
    StoredApproval,
};
pub use payload::{
    clean_name, AboutNewComputer, Account, Approval, ApproverClass, ApprovingDevice, Membership,
    NotStoredReason, PairedComputer, Platform, Proof, Receipt,
};
#[cfg(feature = "verify")]
pub use statement::verify_recipient;
pub use statement::{
    write_statements, PreparedStatement, Recipient, Statement, StatementClaims, StatementComputer,
    StatementEntry,
};

/// Why an exchange step, code or statement was refused. Errors never contain
/// a code, plaintext, key or other input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Another wire version: one of the apps needs an update.
    Version,
    /// The confirmation tag did not match. Wrong codes and tampered tags are indistinguishable.
    WrongCode,
    /// The encoding, message shape or sealed payload was malformed.
    Malformed,
    /// A value or combination of values is not allowed on the wire.
    NotAllowed,
    /// The statement signature was malformed or did not verify with the registered key.
    Signature,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Version => "unsupported version",
            Self::WrongCode => "code did not match",
            Self::Malformed => "malformed message",
            Self::NotAllowed => "value not allowed",
            Self::Signature => "invalid statement signature",
        })
    }
}

impl std::error::Error for Error {}

/// Error from spending a new computer's request on an `m1`.
pub type AnswerError = Error;

use chacha20poly1305::{
    aead::{AeadInPlace, KeyInit},
    ChaCha20Poly1305, Nonce,
};
use hkdf::Hkdf;
use rand_core::{CryptoRng, OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[cfg(all(test, feature = "verify"))]
#[path = "exchange_samples_tests.rs"]
mod samples_tests;

#[cfg(test)]
#[test]
fn a_later_version_with_other_members_asks_for_an_update() {
    let later = br#"{"v":2,"something":"new"}"#;
    assert_eq!(run_of(later), Err(Error::Version));
    assert_eq!(
        run_of(br#"{"v":1,"something":"new"}"#),
        Err(Error::Malformed)
    );
}

use crate::{
    code::{self, CodeKind},
    cpace::{self, lv_cat, Isk, KeyShare, Share},
    payload::ulid,
    wire::{
        b64, check, decode, encode, fixed, parse, present, version, DECISION_LIMIT, SHORT, VERSION,
    },
    AboutNewComputer, AnswerError, Approval, Code, Entered, Error, NotStoredReason,
    PreparedStatement, Receipt, Recipient,
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct M0 {
    v: u64,
    run: String,
    digits: String,
    qr: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct M1 {
    v: u64,
    kind: CodeKind,
    share: String,
    tag: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct M2 {
    tag: String,
    sealed: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    sealed: String,
}

#[derive(Serialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
enum DecisionOut<'a> {
    No,
    Add(&'a Approval),
}

#[derive(Deserialize)]
#[serde(tag = "decision", rename_all = "lowercase")]
enum DecisionIn {
    No,
    Add(Box<Approval>),
}

#[derive(Serialize, Deserialize)]
struct ReceiptBody {
    stored: bool,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    reason: Option<NotStoredReason>,
}

/// Read `m0` or `m1`. The version is judged first, because a later version may
/// have other members, and that means an update and not a broken message.
fn parse_versioned<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    #[derive(Deserialize)]
    struct Version {
        v: u64,
    }
    version(parse::<Version>(bytes, SHORT)?.v)?;
    parse(bytes, SHORT)
}

struct ParsedM0 {
    run: [u8; 32],
    digits: Share,
    qr: Share,
}

impl ParsedM0 {
    fn read(bytes: &[u8]) -> Result<Self, Error> {
        let m: M0 = parse_versioned(bytes)?;
        let digits = fixed(&m.digits)?;
        let qr = fixed(&m.qr)?;
        check(digits != qr && cpace::valid(&digits) && cpace::valid(&qr))?;
        Ok(Self {
            run: fixed(&m.run)?,
            digits,
            qr,
        })
    }
}

/// Extract the random run identifier from a valid `m0`. Use it in the durable
/// guess counter and to bind later statements to this exchange.
pub fn run_of(m0: &[u8]) -> Result<[u8; 32], Error> {
    Ok(ParsedM0::read(m0)?.run)
}

fn sid(request: &str, run: &[u8; 32]) -> [u8; 64] {
    Sha512::digest(lv_cat(&[VERSION.as_bytes(), request.as_bytes(), run])).into()
}

fn context(kind: CodeKind) -> Vec<u8> {
    lv_cat(&[VERSION.as_bytes(), kind.label()])
}

struct Exchange {
    sid: [u8; 64],
    isk: Isk,
    transcript: Sha512,
}

impl Exchange {
    fn new(sid: [u8; 64], isk: Isk, m0: &[u8], m1: &[u8]) -> Self {
        Self {
            sid,
            isk,
            transcript: Sha512::new().chain_update(lv_cat(&[m0, m1])),
        }
    }

    fn record(&mut self, received: &[u8]) {
        // The transcript sees the original wire bytes, not a reserialized message.
        self.transcript.update(lv_cat(&[received]));
    }

    fn key(&self, name: &[u8]) -> Zeroizing<[u8; 32]> {
        let hash = self.transcript.clone().finalize();
        let info = lv_cat(&[VERSION.as_bytes(), name, &hash]);
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha512>::new(Some(&self.sid), &self.isk[..])
            .expand(&info, &mut *key)
            .expect("fixed HKDF output length");
        key
    }

    fn seal(&self, name: &[u8], mut bytes: Zeroizing<Vec<u8>>) -> String {
        let key = self.key(name);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        // Each message label and transcript gets a one-use key in a consuming state.
        cipher
            .encrypt_in_place(&Nonce::default(), b"", &mut *bytes)
            .expect("bounded plaintext");
        b64(&bytes)
    }

    fn open(&self, name: &[u8], sealed: &str) -> Result<Zeroizing<Vec<u8>>, Error> {
        let mut bytes = Zeroizing::new(decode(sealed)?);
        let key = self.key(name);
        let cipher = ChaCha20Poly1305::new((&*key).into());
        cipher
            .decrypt_in_place(&Nonce::default(), b"", &mut *bytes)
            .map_err(|_| Error::Malformed)?;
        Ok(bytes)
    }

    fn proof_challenge(&self) -> [u8; 32] {
        Sha256::new()
            .chain_update(b"ck-add-computer-attest-v1")
            .chain_update(self.transcript.clone().finalize())
            .finalize()
            .into()
    }
}

/// The new computer, showing a code and waiting for the request's first `m1`.
pub struct NewComputer {
    digits: Zeroizing<[u8; 8]>,
    qr: Zeroizing<[u8; 32]>,
    digits_share: KeyShare,
    qr_share: KeyShare,
    sid: [u8; 64],
    m0: Vec<u8>,
}

impl NewComputer {
    /// Create a request with fresh secrets. Supply a freshly generated canonical
    /// ULID and send it with the returned `m0` to the service. No clock or
    /// persistence is used by this crate.
    pub fn start(request: &str) -> Result<(Self, Vec<u8>), Error> {
        Self::start_with_rng(request, &mut OsRng)
    }

    fn start_with_rng(
        request: &str,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<u8>), Error> {
        check(ulid(request))?;
        loop {
            let digits = code::random_digits(rng);
            let mut qr = Zeroizing::new([0; 32]);
            rng.fill_bytes(&mut *qr);
            let mut run = [0; 32];
            rng.fill_bytes(&mut run);
            let sid = sid(request, &run);
            let Some(digits_share) =
                KeyShare::new(&digits[..], &context(CodeKind::Digits), &sid, rng)
            else {
                continue;
            };
            let Some(qr_share) = KeyShare::new(&qr[..], &context(CodeKind::Qr), &sid, rng) else {
                continue;
            };
            if digits_share.share == qr_share.share {
                continue;
            }
            let m0 = encode(&M0 {
                v: 1,
                run: b64(&run),
                digits: b64(&digits_share.share),
                qr: b64(&qr_share.share),
            });
            return Ok((
                Self {
                    digits,
                    qr,
                    digits_share,
                    qr_share,
                    sid,
                    m0: m0.clone(),
                },
                m0,
            ));
        }
    }

    /// Make the screen text and QR link using the four digits assigned by the
    /// service. Do not retain either text beyond this request.
    pub fn code(&self, finder: &str) -> Result<Code, Error> {
        code::make(finder, &self.digits, &self.qr)
    }

    /// Spend the request and its two secrets, whether the answer succeeds or
    /// fails. Count this guess durably before calling. On error send no reply.
    ///
    /// ```compile_fail,E0382
    /// use cortexkit_add_computer::{AboutNewComputer, NewComputer};
    /// fn retry(n: NewComputer, about: &AboutNewComputer) {
    ///     let _ = n.answer(b"invalid", about);
    ///     let _ = n.answer(b"a second try", about);
    /// }
    /// ```
    pub fn answer(
        self,
        m1: &[u8],
        about: &AboutNewComputer,
    ) -> Result<(AwaitDecision, Vec<u8>), AnswerError> {
        let parsed: M1 = parse_versioned(m1)?;
        let peer = fixed(&parsed.share)?;
        let received: [u8; 64] = fixed(&parsed.tag)?;
        check(peer != self.digits_share.share && peer != self.qr_share.share)?;
        let own = match parsed.kind {
            CodeKind::Digits => &self.digits_share,
            CodeKind::Qr => &self.qr_share,
        };
        let isk = own.initiator(&self.sid, &peer).ok_or(Error::NotAllowed)?;
        if !bool::from(received.ct_eq(&cpace::tag(&self.sid, &isk, &peer, cpace::APPROVER))) {
            return Err(Error::WrongCode);
        }
        about.validate()?;
        let tag = cpace::tag(&self.sid, &isk, &own.share, cpace::NEW);
        let mut exchange = Exchange::new(self.sid, isk, &self.m0, m1);
        let sealed = exchange.seal(b"m2", Zeroizing::new(encode(about)));
        let m2 = encode(&M2 {
            tag: b64(&tag),
            sealed,
        });
        check(m2.len() <= SHORT)?;
        exchange.record(&m2);
        Ok((
            AwaitDecision {
                exchange,
                device_key: about.device_key.clone(),
                account: about.member.as_ref().map(|m| m.account.clone()),
            },
            m2,
        ))
    }
}

/// The new computer, waiting for the person's authenticated decision.
pub struct AwaitDecision {
    exchange: Exchange,
    device_key: String,
    account: Option<String>,
}

/// What the person decided. No continuation is returned for a decline.
#[expect(
    clippy::large_enum_variant,
    reason = "the add branch returns the approval and its one-use receipt state"
)]
pub enum Decided {
    /// The person declined; send no receipt.
    No,
    /// The approval and the one-use state for acknowledging its storage.
    Add(Approval, AwaitStored),
}

impl AwaitDecision {
    /// Read and authenticate `m3`. If added, persist the approval durably as
    /// waiting before sending a positive receipt. An invalid `m3` ends the exchange.
    pub fn read(self, m3: &[u8]) -> Result<Decided, Error> {
        let mut exchange = self.exchange;
        let outer: Envelope = parse(m3, DECISION_LIMIT)?;
        let bytes = exchange.open(b"m3", &outer.sealed)?;
        match parse::<DecisionIn>(&bytes, DECISION_LIMIT)? {
            DecisionIn::No => Ok(Decided::No),
            DecisionIn::Add(approval) => {
                approval.validate()?;
                check(
                    !approval.names(&self.device_key)
                        && self
                            .account
                            .is_none_or(|account| account == approval.account.id),
                )?;
                let challenge = exchange.proof_challenge();
                exchange.record(m3);
                Ok(Decided::Add(
                    *approval,
                    AwaitStored {
                        exchange,
                        challenge,
                    },
                ))
            }
        }
    }
}

/// The new computer's one-use state for reporting whether an approval is durable.
pub struct AwaitStored {
    exchange: Exchange,
    challenge: [u8; 32],
}

impl AwaitStored {
    /// Challenge for an Android build proof. For App Attest, use SHA-256 of
    /// this value as the client data hash. Verify the proof outside this crate.
    pub fn proof_challenge(&self) -> [u8; 32] {
        self.challenge
    }

    /// Send `m4` once the approval is durably stored as waiting. It still gives
    /// nobody access. End the pending approval when the service says it ended
    /// without an approval, on revocation, or 24 hours after joining could begin.
    pub fn stored(self) -> Vec<u8> {
        self.receipt(true, None)
    }

    /// Send `m4` for an approval that could not be accepted or saved.
    pub fn not_stored(self, reason: NotStoredReason) -> Vec<u8> {
        self.receipt(false, Some(reason))
    }

    fn receipt(self, stored: bool, reason: Option<NotStoredReason>) -> Vec<u8> {
        let sealed = self.exchange.seal(
            b"m4",
            Zeroizing::new(encode(&ReceiptBody { stored, reason })),
        );
        encode(&Envelope { sealed })
    }
}

/// The approver, waiting for the new computer to authenticate `m2`.
pub struct Approver {
    exchange: Exchange,
    new_share: Share,
    request: String,
    run: [u8; 32],
}

impl Approver {
    /// Spend the entered code against the request ID and `m0` obtained from the
    /// service. Count this guess durably before sending the returned `m1`.
    /// Only call once for each input of the person; do not retry guesses automatically.
    pub fn begin(entered: Entered, request: &str, m0: &[u8]) -> Result<(Self, Vec<u8>), Error> {
        Self::begin_with_rng(entered, request, m0, &mut OsRng)
    }

    fn begin_with_rng(
        entered: Entered,
        request: &str,
        m0: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<u8>), Error> {
        check(ulid(request))?;
        let ParsedM0 { run, digits, qr } = ParsedM0::read(m0)?;
        let kind = entered.kind();
        let sid = sid(request, &run);
        let new_share = match kind {
            CodeKind::Digits => digits,
            CodeKind::Qr => qr,
        };
        let own = KeyShare::new(entered.secret.bytes(), &context(kind), &sid, rng)
            .ok_or(Error::NotAllowed)?;
        check(own.share != digits && own.share != qr)?;
        let isk = own.responder(&sid, &new_share).ok_or(Error::NotAllowed)?;
        let tag = cpace::tag(&sid, &isk, &own.share, cpace::APPROVER);
        let m1 = encode(&M1 {
            v: 1,
            kind,
            share: b64(&own.share),
            tag: b64(&tag),
        });
        Ok((
            Self {
                exchange: Exchange::new(sid, isk, m0, &m1),
                new_share,
                request: request.into(),
                run,
            },
            m1,
        ))
    }

    /// Check the other side's tag and authenticate `m2`. Only show the computer's
    /// information after this succeeds. An error ends the exchange.
    pub fn read(self, m2: &[u8]) -> Result<(AwaitPerson, AboutNewComputer), Error> {
        let mut exchange = self.exchange;
        let outer: M2 = parse(m2, SHORT)?;
        let received: [u8; 64] = fixed(&outer.tag)?;
        if !bool::from(received.ct_eq(&cpace::tag(
            &exchange.sid,
            &exchange.isk,
            &self.new_share,
            cpace::NEW,
        ))) {
            return Err(Error::WrongCode);
        }
        let about: AboutNewComputer = parse(&exchange.open(b"m2", &outer.sealed)?, SHORT)?;
        about.validate()?;
        exchange.record(m2);
        Ok((
            AwaitPerson {
                exchange,
                about: about.clone(),
                request: self.request,
                run: self.run,
            },
            about,
        ))
    }
}

/// The approver, after authentication and before the person decides.
pub struct AwaitPerson {
    exchange: Exchange,
    about: AboutNewComputer,
    request: String,
    run: [u8; 32],
}

impl AwaitPerson {
    /// Challenge for an Android build proof. For App Attest, use SHA-256 of
    /// this value as the client data hash. Include an available proof in `m3`.
    pub fn proof_challenge(&self) -> [u8; 32] {
        self.exchange.proof_challenge()
    }

    /// Prepare one phone statement per signing key before sending `m3`.
    /// The phone may sign at the person's check, but must keep the signature
    /// on the phone until a matching `m4` with `stored: true` is authenticated.
    /// If there is no such receipt, discard the signature.
    pub fn prepare_statement(
        &self,
        approval: &Approval,
        recipients: Vec<Recipient>,
        issued_at_ms: u64,
        expires_at_ms: u64,
    ) -> Result<PreparedStatement, Error> {
        self.validate_approval(approval)?;
        PreparedStatement::new(
            Approved {
                approval: approval.clone(),
                about: self.about.clone(),
                request: self.request.clone(),
                run: self.run,
            },
            recipients,
            issued_at_ms,
            expires_at_ms,
        )
    }

    fn validate_approval(&self, approval: &Approval) -> Result<(), Error> {
        approval.validate()?;
        check(
            !approval.names(&self.about.device_key)
                && self
                    .about
                    .member
                    .as_ref()
                    .is_none_or(|m| m.account == approval.account.id),
        )
    }

    /// Seal the approval as `m3` once. Consuming this state makes it impossible
    /// to seal a decline or different approval under the same key. Start the
    /// 60-second receipt deadline when you send these exact bytes.
    pub fn approve(self, approval: &Approval) -> Result<(AwaitReceipt, Vec<u8>), Error> {
        self.validate_approval(approval)?;
        let mut exchange = self.exchange;
        let plain = Zeroizing::new(encode(&DecisionOut::Add(approval)));
        check(plain.len() <= DECISION_LIMIT)?;
        let sealed = exchange.seal(b"m3", plain);
        let m3 = encode(&Envelope { sealed });
        check(m3.len() <= DECISION_LIMIT)?;
        exchange.record(&m3);
        let approved = StoredApproval(Box::new(Approved {
            approval: approval.clone(),
            about: self.about,
            request: self.request,
            run: self.run,
        }));
        Ok((AwaitReceipt { exchange, approved }, m3))
    }

    /// Seal a decline as `m3` once and end the exchange. No receipt is expected.
    pub fn decline(self) -> Vec<u8> {
        let sealed = self
            .exchange
            .seal(b"m3", Zeroizing::new(encode(&DecisionOut::No)));
        encode(&Envelope { sealed })
    }
}

/// The approver, waiting for the new computer to acknowledge its pending approval.
pub struct AwaitReceipt {
    exchange: Exchange,
    approved: StoredApproval,
}

impl AwaitReceipt {
    /// Authenticate `m4`. Accept it only within 60 seconds of sending `m3`
    /// and never after restart. Without a positive receipt, end the request at
    /// the service and do not approve or issue statements.
    pub fn read(self, m4: &[u8]) -> Result<Receipt, Error> {
        let outer: Envelope = parse(m4, SHORT)?;
        let receipt: ReceiptBody = parse(&self.exchange.open(b"m4", &outer.sealed)?, SHORT)?;
        match (receipt.stored, receipt.reason) {
            (true, None) => Ok(Receipt::Stored(self.approved)),
            (false, Some(reason)) => Ok(Receipt::NotStored(reason)),
            _ => Err(Error::NotAllowed),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Approved {
    pub(crate) approval: Approval,
    pub(crate) about: AboutNewComputer,
    pub(crate) request: String,
    pub(crate) run: [u8; 32],
}

/// The exact approval and authenticated computer from a positively acknowledged
/// exchange. This is the input to [`crate::Statement::new`] and
/// [`PreparedStatement::into_statement`].
#[derive(Debug)]
pub struct StoredApproval(Box<Approved>);

impl StoredApproval {
    pub(crate) fn approved(&self) -> &Approved {
        &self.0
    }

    /// The approval the person gave.
    pub fn approval(&self) -> &Approval {
        &self.0.approval
    }

    /// The authenticated computer details the approver was shown.
    pub fn about(&self) -> &AboutNewComputer {
        &self.0.about
    }

    /// The request ID that was bound to this exchange.
    pub fn request(&self) -> &str {
        &self.0.request
    }

    /// The 32-byte run identifier from this exchange's `m0`.
    pub fn run(&self) -> &[u8; 32] {
        &self.0.run
    }
}

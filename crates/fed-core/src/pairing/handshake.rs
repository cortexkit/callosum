use snow::{Builder, HandshakeState, TransportState};

use super::{DUMMY_PSK, PAIRING_PATTERN, PLAIN_PATTERN, PROLOGUE};
use crate::identity::{DeviceKeypair, PublicKey};

/// A verified first message, not permission to answer. For a pairing candidate
/// the caller must check live account membership and atomically claim the window
/// before calling `finish`. No response bytes exist until that explicit step.
pub struct ResponderHandshake {
    pub initiator_static: PublicKey,
    state: HandshakeState,
}

pub enum TrialOutcome {
    /// The normal IK proof also passed the supplied roster pin check.
    PlainIk(ResponderHandshake),
    /// PSK authenticated, but account admission and the single-use claim remain.
    PairingCandidate(ResponderHandshake),
    /// No state capable of generating a response is returned on refusal.
    Refused,
}

// Keep the successful Noise state inline to avoid another allocation on every
// ordinary pinned reconnect, as with the combined responder trial outcome.
#[allow(clippy::large_enum_variant)]
pub enum PlainIkTrial {
    Pinned(ResponderHandshake),
    Unknown(PublicKey),
    Failed,
}

pub struct CompletedHandshake {
    pub initiator_static: PublicKey,
    pub message2: [u8; 48],
    pub handshake_hash: [u8; 32],
    pub transport: TransportState,
}

impl ResponderHandshake {
    /// Generate message 2 only after the caller's admission/claim gates succeed.
    pub fn finish(mut self) -> Result<CompletedHandshake, snow::Error> {
        let mut message2 = [0; 48];
        let n = self.state.write_message(&[], &mut message2)?;
        if n != message2.len() || !self.state.is_handshake_finished() {
            return Err(snow::Error::Input);
        }
        let handshake_hash = self
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| snow::Error::Input)?;
        Ok(CompletedHandshake {
            initiator_static: self.initiator_static,
            message2,
            handshake_hash,
            transport: self.state.into_transport_mode()?,
        })
    }
}

pub(super) fn builder<'a>(pairing: bool) -> Builder<'a> {
    Builder::new(
        if pairing {
            PAIRING_PATTERN
        } else {
            PLAIN_PATTERN
        }
        .parse()
        .expect("fixed Noise pattern"),
    )
    .prologue(PROLOGUE)
    .expect("fixed prologue")
}

/// Try normal IK first, from fresh state, retaining its existing roster gate.
/// A valid but unknown plain-IK peer is refused, never reinterpreted as pairing.
/// Otherwise retry IKpsk1 from fresh state, using a dummy PSK if no window exists.
/// Setup failures are errors; invalid messages are `Refused`. Nothing writes I/O.
/// `window_psk` must be supplied only for a currently usable pairing window.
pub fn responder_trial(
    message1: &[u8],
    local: &DeviceKeypair,
    pinned: &[PublicKey],
    window_psk: Option<&[u8; 32]>,
) -> Result<TrialOutcome, snow::Error> {
    trial_with(message1, local.private_bytes(), pinned, window_psk, builder)
}

/// Preserve the ordinary listener's local unknown-key diagnostic without
/// repeating cryptographic work or making any response possible on refusal.
pub fn responder_trial_diagnosed(
    message1: &[u8],
    local: &DeviceKeypair,
    pinned: &[PublicKey],
    window_psk: Option<&[u8; 32]>,
) -> Result<(TrialOutcome, Option<PublicKey>), snow::Error> {
    trial_diagnosed(message1, local.private_bytes(), pinned, window_psk, builder)
}

/// Perform only the ordinary IK step, so a pinned reconnect need not consult
/// pairing storage. An authenticated but unpinned plain peer is not a PSK proof.
pub fn plain_ik_trial(
    message1: &[u8],
    local: &DeviceKeypair,
    pinned: &[PublicKey],
) -> Result<PlainIkTrial, snow::Error> {
    plain_trial_with(message1, local.private_bytes(), pinned, builder(false))
}

/// Continue after a failed plain-IK step from a fresh Noise state. A dummy-PSK
/// success never returns a candidate when no usable window was supplied.
pub fn pairing_trial(
    message1: &[u8],
    local: &DeviceKeypair,
    window_psk: Option<&[u8; 32]>,
) -> Result<Option<ResponderHandshake>, snow::Error> {
    pairing_trial_with(message1, local.private_bytes(), window_psk, builder(true))
}

/// A computer pairing message 1 (fed-wire §3.8): plain IK under the
/// `subc-fed/1 computer-pair` prologue, from a fresh Noise state. The whole
/// message is read, including its final payload tag and the small-order check
/// on the initiator's static key; `None` means it failed either. Success is not
/// permission to answer: the caller checks its window and takes a hold before
/// calling `finish`, and no response bytes exist until then.
pub fn computer_pairing_trial(
    message1: &[u8],
    local: &DeviceKeypair,
) -> Result<Option<ResponderHandshake>, snow::Error> {
    if message1.len() != crate::cpair::MESSAGE_1_LEN {
        return Ok(None);
    }
    let state = Builder::new(
        crate::cpair::CPAIR_PATTERN
            .parse()
            .expect("fixed Noise pattern"),
    )
    .prologue(crate::cpair::CPAIR_PROLOGUE)?
    .local_private_key(local.private_bytes())?
    .build_responder()?;
    Ok(read_first(state, message1))
}

/// Authenticate a complete first message before the runtime checks admission.
pub fn remote_pairing_trial(
    message1: &[u8; 96],
    local: &DeviceKeypair,
    purpose: crate::remote_pair::Purpose,
    mode: crate::remote_pair::Mode,
) -> Result<Option<ResponderHandshake>, snow::Error> {
    let Ok(prologue) = crate::remote_pair::prologue(purpose, mode) else {
        return Ok(None);
    };
    let state = Builder::new(PLAIN_PATTERN.parse().expect("fixed Noise pattern"))
        .prologue(&prologue)?
        .local_private_key(local.private_bytes())?
        .build_responder()?;
    Ok(read_first(state, message1))
}

pub(super) fn trial_with<'a>(
    message1: &[u8],
    private: &'a [u8; 32],
    pinned: &[PublicKey],
    window_psk: Option<&'a [u8; 32]>,
    make_builder: impl FnMut(bool) -> Builder<'a>,
) -> Result<TrialOutcome, snow::Error> {
    Ok(trial_diagnosed(message1, private, pinned, window_psk, make_builder)?.0)
}

fn trial_diagnosed<'a>(
    message1: &[u8],
    private: &'a [u8; 32],
    pinned: &[PublicKey],
    window_psk: Option<&'a [u8; 32]>,
    mut make_builder: impl FnMut(bool) -> Builder<'a>,
) -> Result<(TrialOutcome, Option<PublicKey>), snow::Error> {
    if message1.len() != 96 {
        return Ok((TrialOutcome::Refused, None));
    }
    match plain_trial_with(message1, private, pinned, make_builder(false))? {
        PlainIkTrial::Pinned(hs) => return Ok((TrialOutcome::PlainIk(hs), None)),
        PlainIkTrial::Unknown(key) => return Ok((TrialOutcome::Refused, Some(key))),
        PlainIkTrial::Failed => {}
    }
    let candidate = pairing_trial_with(message1, private, window_psk, make_builder(true))?;
    Ok((
        candidate
            .map(TrialOutcome::PairingCandidate)
            .unwrap_or(TrialOutcome::Refused),
        None,
    ))
}

fn plain_trial_with<'a>(
    message1: &[u8],
    private: &'a [u8; 32],
    pinned: &[PublicKey],
    builder: Builder<'a>,
) -> Result<PlainIkTrial, snow::Error> {
    if message1.len() != 96 {
        return Ok(PlainIkTrial::Failed);
    }
    let plain = builder.local_private_key(private)?.build_responder()?;
    Ok(match read_first(plain, message1) {
        Some(hs) if pinned.contains(&hs.initiator_static) => PlainIkTrial::Pinned(hs),
        Some(hs) => PlainIkTrial::Unknown(hs.initiator_static),
        None => PlainIkTrial::Failed,
    })
}

fn pairing_trial_with<'a>(
    message1: &[u8],
    private: &'a [u8; 32],
    window_psk: Option<&'a [u8; 32]>,
    builder: Builder<'a>,
) -> Result<Option<ResponderHandshake>, snow::Error> {
    if message1.len() != 96 {
        return Ok(None);
    }
    let pairing = builder
        .local_private_key(private)?
        .psk(1, window_psk.unwrap_or(&DUMMY_PSK))?
        .build_responder()?;
    let candidate = read_first(pairing, message1);
    // The dummy key is public and can authenticate a crafted message. Its
    // success must never create a candidate when there is no usable window.
    Ok(match (window_psk, candidate) {
        (Some(_), Some(hs)) => Some(hs),
        _ => None,
    })
}

pub(super) fn read_first(mut state: HandshakeState, message1: &[u8]) -> Option<ResponderHandshake> {
    // Reading the empty payload verifies message 1's final tag, which is the
    // proof of the PSK. Decrypting the static-key field alone proves no secret.
    if state.read_message(message1, &mut []).ok()? != 0 {
        return None;
    }
    // A small-order static is refused as a failed read: snow accepts it
    // without the sender knowing a matching static private key, so it proves
    // no identity (even when the message does prove the pairing PSK).
    let initiator_static =
        PublicKey::try_from_bytes(state.get_remote_static()?.try_into().ok()?).ok()?;
    Some(ResponderHandshake {
        initiator_static,
        state,
    })
}

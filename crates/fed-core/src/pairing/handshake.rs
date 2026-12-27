use std::sync::Arc;

use snow::{Builder, TransportState};

use super::{DUMMY_PSK, PAIRING_PATTERN, PLAIN_PATTERN, PROLOGUE};
use crate::{
    identity::{IdentityProvider, PublicKey},
    transport::{provider::ProviderHandshake, TransportError},
};

/// A verified first message, not permission to answer. For a pairing candidate
/// the caller must check live account membership and atomically claim the window
/// before calling `finish`. No response bytes exist until that explicit step.
pub struct ResponderHandshake {
    pub initiator_static: PublicKey,
    state: ProviderHandshake,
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
    pub fn finish(mut self) -> Result<CompletedHandshake, TransportError> {
        let mut message2 = [0; 48];
        let n = self.state.write_message(&[], &mut message2)?;
        if n != message2.len() || !self.state.state.is_handshake_finished() {
            return Err(TransportError::noise(snow::Error::Input));
        }
        let handshake_hash = self
            .state
            .state
            .get_handshake_hash()
            .try_into()
            .map_err(|_| TransportError::noise(snow::Error::Input))?;
        Ok(CompletedHandshake {
            initiator_static: self.initiator_static,
            message2,
            handshake_hash,
            transport: self
                .state
                .state
                .into_transport_mode()
                .map_err(TransportError::noise)?,
        })
    }
}

#[cfg(test)]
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
/// Setup and provider failures are errors; invalid messages are `Refused`.
/// Nothing writes I/O.
/// `window_psk` must be supplied only for a currently usable pairing window.
pub fn responder_trial(
    message1: &[u8],
    local: Arc<dyn IdentityProvider>,
    pinned: &[PublicKey],
    window_psk: Option<&[u8; 32]>,
) -> Result<TrialOutcome, TransportError> {
    Ok(responder_trial_diagnosed(message1, local, pinned, window_psk)?.0)
}

/// Preserve the ordinary listener's local unknown-key diagnostic without
/// repeating cryptographic work or making any response possible on refusal.
pub fn responder_trial_diagnosed(
    message1: &[u8],
    local: Arc<dyn IdentityProvider>,
    pinned: &[PublicKey],
    window_psk: Option<&[u8; 32]>,
) -> Result<(TrialOutcome, Option<PublicKey>), TransportError> {
    trial_diagnosed(message1, pinned, window_psk, |psk| {
        build_trial(local.clone(), psk)
    })
}

/// Perform only the ordinary IK step, so a pinned reconnect need not consult
/// pairing storage. An authenticated but unpinned plain peer is not a PSK proof.
pub fn plain_ik_trial(
    message1: &[u8],
    local: Arc<dyn IdentityProvider>,
    pinned: &[PublicKey],
) -> Result<PlainIkTrial, TransportError> {
    plain_trial_with(message1, pinned, || build_trial(local, None))
}

/// Authenticate an ordinary listener message 1 without writing. This
/// proves the initiator's key and nothing more: before the caller finishes the
/// reply, it has to check whether that key is paired, or may only be told goodbye.
pub fn authenticate_plain_message1(
    message1: &[u8; 96],
    local: Arc<dyn IdentityProvider>,
) -> Result<Option<ResponderHandshake>, TransportError> {
    read_first(build_trial(local, None)?, message1)
}

/// Continue after a failed plain-IK step from a fresh Noise state. A dummy-PSK
/// success never returns a candidate when no usable window was supplied.
pub fn pairing_trial(
    message1: &[u8],
    local: Arc<dyn IdentityProvider>,
    window_psk: Option<&[u8; 32]>,
) -> Result<Option<ResponderHandshake>, TransportError> {
    pairing_trial_with(message1, window_psk, |psk| build_trial(local, Some(psk)))
}

/// A computer pairing message 1 (fed-wire §3.8): plain IK under the
/// `subc-fed/1 computer-pair` prologue, from a fresh Noise state. The whole
/// message is read, including its final payload tag and the small-order check
/// on the initiator's static key; `None` means it failed either. Success is not
/// permission to answer: the caller checks its window and takes a hold before
/// calling `finish`, and no response bytes exist until then.
pub fn computer_pairing_trial(
    message1: &[u8],
    local: Arc<dyn IdentityProvider>,
) -> Result<Option<ResponderHandshake>, TransportError> {
    if message1.len() != crate::cpair::MESSAGE_1_LEN {
        return Ok(None);
    }
    let state = ProviderHandshake::build(
        local,
        crate::cpair::CPAIR_PATTERN,
        crate::cpair::CPAIR_PROLOGUE,
        Builder::build_responder,
    )?;
    read_first(state, message1)
}

/// Authenticate a complete first message before the runtime checks admission.
pub fn remote_pairing_trial(
    message1: &[u8; 96],
    local: Arc<dyn IdentityProvider>,
    purpose: crate::remote_pair::Purpose,
    mode: crate::remote_pair::Mode,
) -> Result<Option<ResponderHandshake>, TransportError> {
    let Ok(prologue) = crate::remote_pair::prologue(purpose, mode) else {
        return Ok(None);
    };
    let state =
        ProviderHandshake::build(local, PLAIN_PATTERN, &prologue, Builder::build_responder)?;
    read_first(state, message1)
}

fn build_trial(
    local: Arc<dyn IdentityProvider>,
    psk: Option<&[u8; 32]>,
) -> Result<ProviderHandshake, TransportError> {
    let pattern = if psk.is_some() {
        PAIRING_PATTERN
    } else {
        PLAIN_PATTERN
    };
    ProviderHandshake::build(local, pattern, PROLOGUE, |builder| match psk {
        Some(psk) => builder.psk(1, psk)?.build_responder(),
        None => builder.build_responder(),
    })
}

#[cfg(test)]
pub(super) fn trial_with<'a>(
    message1: &[u8],
    private: &'a [u8; 32],
    pinned: &[PublicKey],
    window_psk: Option<&'a [u8; 32]>,
    mut make_builder: impl FnMut(bool) -> Builder<'a>,
) -> Result<TrialOutcome, TransportError> {
    Ok(trial_diagnosed(message1, pinned, window_psk, |psk| {
        let builder = make_builder(psk.is_some())
            .local_private_key(private)
            .map_err(TransportError::noise)?;
        let builder = match psk {
            Some(psk) => builder.psk(1, psk).map_err(TransportError::noise)?,
            None => builder,
        };
        let state = builder.build_responder().map_err(TransportError::noise)?;
        Ok(ProviderHandshake::from_test_state(state))
    })?
    .0)
}

fn trial_diagnosed<'a>(
    message1: &[u8],
    pinned: &[PublicKey],
    window_psk: Option<&'a [u8; 32]>,
    mut make_state: impl FnMut(Option<&'a [u8; 32]>) -> Result<ProviderHandshake, TransportError>,
) -> Result<(TrialOutcome, Option<PublicKey>), TransportError> {
    if message1.len() != 96 {
        return Ok((TrialOutcome::Refused, None));
    }
    match plain_trial_with(message1, pinned, || make_state(None))? {
        PlainIkTrial::Pinned(hs) => return Ok((TrialOutcome::PlainIk(hs), None)),
        PlainIkTrial::Unknown(key) => return Ok((TrialOutcome::Refused, Some(key))),
        PlainIkTrial::Failed => {}
    }
    let candidate = pairing_trial_with(message1, window_psk, |psk| make_state(Some(psk)))?;
    Ok((
        candidate
            .map(TrialOutcome::PairingCandidate)
            .unwrap_or(TrialOutcome::Refused),
        None,
    ))
}

fn plain_trial_with(
    message1: &[u8],
    pinned: &[PublicKey],
    make_state: impl FnOnce() -> Result<ProviderHandshake, TransportError>,
) -> Result<PlainIkTrial, TransportError> {
    if message1.len() != 96 {
        return Ok(PlainIkTrial::Failed);
    }
    Ok(match read_first(make_state()?, message1)? {
        Some(hs) if pinned.contains(&hs.initiator_static) => PlainIkTrial::Pinned(hs),
        Some(hs) => PlainIkTrial::Unknown(hs.initiator_static),
        None => PlainIkTrial::Failed,
    })
}

fn pairing_trial_with<'a>(
    message1: &[u8],
    window_psk: Option<&'a [u8; 32]>,
    make_state: impl FnOnce(&'a [u8; 32]) -> Result<ProviderHandshake, TransportError>,
) -> Result<Option<ResponderHandshake>, TransportError> {
    if message1.len() != 96 {
        return Ok(None);
    }
    let candidate = read_first(make_state(window_psk.unwrap_or(&DUMMY_PSK))?, message1)?;
    // The dummy key is public and can authenticate a crafted message. Its
    // success must never create a candidate when there is no usable window.
    Ok(match (window_psk, candidate) {
        (Some(_), Some(hs)) => Some(hs),
        _ => None,
    })
}

pub(super) fn read_first(
    mut state: ProviderHandshake,
    message1: &[u8],
) -> Result<Option<ResponderHandshake>, TransportError> {
    // Reading the empty payload verifies message 1's final tag, which is the
    // proof of the PSK. Decrypting the static-key field alone proves no secret.
    match state.read_message(message1, &mut []) {
        Ok(0) => {}
        Err(error @ TransportError::Provider(_)) => return Err(error),
        _ => return Ok(None),
    }
    // A small-order static is refused as a failed read: snow accepts it
    // without the sender knowing a matching static private key, so it proves
    // no identity (even when the message does prove the pairing PSK).
    let Some(initiator_static) = state
        .state
        .get_remote_static()
        .and_then(|bytes| bytes.try_into().ok())
        .and_then(|bytes| PublicKey::try_from_bytes(bytes).ok())
    else {
        return Ok(None);
    };
    Ok(Some(ResponderHandshake {
        initiator_static,
        state,
    }))
}

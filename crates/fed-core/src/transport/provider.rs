use std::sync::{Arc, Mutex};

use snow::{
    params::{CipherChoice, DHChoice, HashChoice},
    resolvers::{CryptoResolver, DefaultResolver},
    types::{Cipher, Dh, Hash, Random},
    Builder, HandshakeState,
};
use zeroize::Zeroizing;

use super::TransportError;
use crate::identity::{reject_zero_secret, IdentityProvider, ProviderError, PublicKey, KEY_LEN};

// Snow's IK builder requires a static key to enable its static DH slot. Only
// that slot receives `set`; the ephemeral slot gets a fresh software key from
// `generate`. The marker is never used as a scalar or returned as a key.
const STATIC_SLOT_MARKER: [u8; KEY_LEN] = [0; KEY_LEN];

enum DhFailure {
    InvalidPeer,
    Provider(ProviderError),
}

type FailureSlot = Arc<Mutex<Option<DhFailure>>>;

struct ProviderResolver {
    identity: Arc<dyn IdentityProvider>,
    public: PublicKey,
    failure: FailureSlot,
}

impl CryptoResolver for ProviderResolver {
    fn resolve_rng(&self) -> Option<Box<dyn Random>> {
        DefaultResolver.resolve_rng()
    }

    fn resolve_dh(&self, choice: &DHChoice) -> Option<Box<dyn Dh>> {
        if *choice != DHChoice::Curve25519 {
            return None;
        }
        Some(Box::new(ProviderDh {
            software: DefaultResolver.resolve_dh(choice)?,
            identity: self.identity.clone(),
            public: self.public,
            is_static: false,
            failure: self.failure.clone(),
        }))
    }

    fn resolve_hash(&self, choice: &HashChoice) -> Option<Box<dyn Hash>> {
        DefaultResolver.resolve_hash(choice)
    }

    fn resolve_cipher(&self, choice: &CipherChoice) -> Option<Box<dyn Cipher>> {
        DefaultResolver.resolve_cipher(choice)
    }
}

struct ProviderDh {
    software: Box<dyn Dh>,
    identity: Arc<dyn IdentityProvider>,
    public: PublicKey,
    is_static: bool,
    failure: FailureSlot,
}

impl ProviderDh {
    fn fail(&self, failure: DhFailure) -> snow::Error {
        *self.failure.lock().expect("DH failure slot poisoned") = Some(failure);
        snow::Error::Dh
    }
}

impl Dh for ProviderDh {
    fn name(&self) -> &'static str {
        self.software.name()
    }

    fn pub_len(&self) -> usize {
        KEY_LEN
    }

    fn priv_len(&self) -> usize {
        KEY_LEN
    }

    fn set(&mut self, marker: &[u8]) {
        assert_eq!(marker, STATIC_SLOT_MARKER, "unexpected Noise static marker");
        self.is_static = true;
    }

    fn generate(&mut self, rng: &mut dyn Random) -> Result<(), snow::Error> {
        if self.is_static {
            return Err(snow::Error::Dh);
        }
        self.software.generate(rng)
    }

    fn pubkey(&self) -> &[u8] {
        if self.is_static {
            self.public.as_bytes()
        } else {
            self.software.pubkey()
        }
    }

    fn privkey(&self) -> &[u8] {
        assert!(!self.is_static, "Noise IK must not read the static scalar");
        self.software.privkey()
    }

    fn dh(&self, pubkey: &[u8], out: &mut [u8]) -> Result<(), snow::Error> {
        // Snow passes keys in a max-sized buffer; Curve25519 uses its prefix.
        let public = pubkey.first_chunk::<KEY_LEN>().ok_or(snow::Error::Dh)?;
        let out = out.first_chunk_mut::<KEY_LEN>().ok_or(snow::Error::Dh)?;
        let peer =
            PublicKey::try_from_bytes(*public).map_err(|_| self.fail(DhFailure::InvalidPeer))?;
        if self.is_static {
            let provider_failure = |e| self.fail(DhFailure::Provider(e));
            let shared = self.identity.dh(peer).map_err(provider_failure)?;
            reject_zero_secret(shared.as_bytes()).map_err(provider_failure)?;
            out.copy_from_slice(shared.as_bytes());
        } else {
            let mut shared = Zeroizing::new([0; KEY_LEN]);
            self.software.dh(peer.as_bytes(), shared.as_mut())?;
            reject_zero_secret(&shared).map_err(|_| self.fail(DhFailure::InvalidPeer))?;
            out.copy_from_slice(shared.as_ref());
        }
        Ok(())
    }
}

pub(crate) struct ProviderHandshake {
    pub(crate) state: HandshakeState,
    failure: FailureSlot,
}

impl ProviderHandshake {
    pub(crate) fn build<'a>(
        identity: Arc<dyn IdentityProvider>,
        pattern: &str,
        prologue: &'a [u8],
        build: impl FnOnce(Builder<'a>) -> Result<HandshakeState, snow::Error>,
    ) -> Result<Self, TransportError> {
        let failure = FailureSlot::default();
        let builder = Builder::with_resolver(
            pattern.parse().expect("fixed Noise pattern"),
            Box::new(ProviderResolver {
                public: identity.public_key(),
                identity,
                failure: failure.clone(),
            }),
        )
        .prologue(prologue)
        .map_err(TransportError::noise)?
        .local_private_key(&STATIC_SLOT_MARKER)
        .map_err(TransportError::noise)?;
        let state = build(builder).map_err(TransportError::noise)?;
        Ok(Self { state, failure })
    }

    #[cfg(test)]
    pub(crate) fn from_test_state(state: HandshakeState) -> Self {
        Self {
            state,
            failure: FailureSlot::default(),
        }
    }

    fn error(&self, error: snow::Error) -> TransportError {
        // Snow only returns its own DH error. Take the recorded cause before
        // callers can classify a malformed message as an ordinary failed trial.
        match self
            .failure
            .lock()
            .expect("DH failure slot poisoned")
            .take()
        {
            Some(DhFailure::Provider(error)) => TransportError::Provider(error),
            Some(DhFailure::InvalidPeer) => TransportError::Noise("small-order peer key".into()),
            None => TransportError::noise(error),
        }
    }

    pub(crate) fn read_message(
        &mut self,
        message: &[u8],
        payload: &mut [u8],
    ) -> Result<usize, TransportError> {
        self.state
            .read_message(message, payload)
            .map_err(|e| self.error(e))
    }

    pub(crate) fn write_message(
        &mut self,
        payload: &[u8],
        message: &mut [u8],
    ) -> Result<usize, TransportError> {
        self.state
            .write_message(payload, message)
            .map_err(|e| self.error(e))
    }
}

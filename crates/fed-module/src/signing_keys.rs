//! CortexKit's signed list of signing keys, which proves an account's key when
//! this computer joins. The CortexKit service fetches and keeps the list; this
//! module checks its signature itself.

use std::sync::Arc;

use async_trait::async_trait;
use cortexkit_fed_client::{
    cortexkit_trust::{verify, TrustRoot, VerifiedKeyList, VerifyingKey},
    enrollment::SigningKeyList,
};
use subc_client_rs::{
    ModuleHandle, TrustKeysError, TrustKeysRefresh, TrustKeysReply, TrustKeysResult,
};

/// The ID and the public half (64 lowercase hex characters) of CortexKit's
/// production root key, or `None` as long as there is no such key.
///
/// While it is `None`, joining an account works without the proof. With a key
/// here, no computer joins without it. So fill it in only when the account
/// service sends the certificates and the CortexKit service of the same release
/// answers `trust.keys_get`. A test root must never stand here.
const CORTEXKIT_ROOT: Option<(&str, &str)> = None;

/// `detail.reason` when an account's signing key isn't proven.
pub(crate) const UNPROVEN: &str = "account_key_unproven";
/// What the person reads then.
pub(crate) const UNPROVEN_MESSAGE: &str = "This device couldn't check that the answer really came from CortexKit. Nothing was saved. If you're in a company network, try again from another one.";

/// The list that a join checks the account's key with, if this program has a root key.
pub fn production(service: ModuleHandle) -> Option<Arc<dyn SigningKeyList>> {
    let root = root(CORTEXKIT_ROOT)?;
    Some(Arc::new(ServiceKeyList { service, root }))
}

fn root(configured: Option<(&str, &str)>) -> Option<TrustRoot> {
    configured.map(|(key_id, public_key)| {
        let mut bytes = [0; 32];
        hex::decode_to_slice(public_key, &mut bytes).expect("the root key is 64 hex characters");
        TrustRoot {
            key_id: key_id.into(),
            public_key: VerifyingKey::from_bytes(&bytes).expect("the root key is a valid key"),
        }
    })
}

#[async_trait]
trait KeyListService: Send + Sync + 'static {
    async fn keys(&self, refresh: bool) -> Result<TrustKeysReply, TrustKeysError>;
}

#[async_trait]
impl KeyListService for ModuleHandle {
    async fn keys(&self, refresh: bool) -> Result<TrustKeysReply, TrustKeysError> {
        self.trust_keys_get(refresh).await
    }
}

struct ServiceKeyList<S> {
    service: S,
    root: TrustRoot,
}

impl<S: KeyListService> ServiceKeyList<S> {
    async fn get(&self, refresh: bool) -> Option<VerifiedKeyList> {
        let reply = match self.service.keys(refresh).await {
            Ok(reply) => reply,
            Err(error) => {
                tracing::warn!(target: "signing-keys", refresh, %error, "the CortexKit service didn't return the signing key list");
                return None;
            }
        };
        if reply.result
            == (TrustKeysResult::Refreshed {
                refresh: TrustKeysRefresh::Failed,
            })
        {
            tracing::warn!(target: "signing-keys", "the CortexKit service couldn't look for a newer signing key list");
        }
        match verify(reply.envelope?.as_bytes(), &self.root) {
            Ok(list) => Some(list),
            Err(error) => {
                tracing::warn!(target: "signing-keys", %error, "the signing key list isn't signed by this program's root key");
                None
            }
        }
    }
}

#[async_trait]
impl<S: KeyListService> SigningKeyList for ServiceKeyList<S> {
    async fn stored(&self) -> Option<VerifiedKeyList> {
        self.get(false).await
    }

    async fn refreshed(&self) -> Option<VerifiedKeyList> {
        self.get(true).await
    }
}

#[cfg(test)]
#[path = "signing_keys_tests.rs"]
pub(crate) mod tests;

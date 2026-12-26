//! A computer with an account and its sign-in, for the tests of this crate and of
//! the program.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use std::sync::Arc;

/// The store's fixture with the owner of this computer's sign-in.
pub struct Fixture {
    base: fed_store::fixture::Fixture,
    pub secrets: Arc<crate::secret_source::SecretSource>,
}

impl std::ops::Deref for Fixture {
    type Target = fed_store::fixture::Fixture;

    fn deref(&self) -> &Self::Target {
        &self.base
    }
}

impl std::ops::DerefMut for Fixture {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.base
    }
}

impl From<fed_store::fixture::Fixture> for Fixture {
    fn from(base: fed_store::fixture::Fixture) -> Self {
        let secrets = Arc::new(crate::secret_source::SecretSource::from_keypair(
            base.local.clone(),
            base.store.clone(),
        ));
        secrets.initialize_credential(&base.credential).unwrap();
        let fixture = Self { base, secrets };
        fixture.change_account("account-a", "11");
        fixture
    }
}

impl Default for Fixture {
    fn default() -> Self {
        Self::new()
    }
}

impl Fixture {
    pub fn new() -> Self {
        fed_store::fixture::Fixture::new().into()
    }

    pub fn change_account(&self, account: &str, signing_byte: &str) {
        let body = URL_SAFE_NO_PAD.encode(serde_json::json!({"account_id":account,"x25519_pubkey_hex":self.local.public().to_hex(),"token_id":"test","token_version":"1","expires_at_ms":"4102444800000"}).to_string());
        self.secrets
            .publish_sign_in(
                format!("{body}.test"),
                fed_core::rdv::AccountSigningKeyPin {
                    key_id: account.into(),
                    ed25519_pubkey_hex: signing_byte.repeat(32),
                },
            )
            .unwrap();
    }
}

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use fed_core::rdv::AccountSigningKeyPin;

use super::*;

/// A sign-in of an account, with a token whose readable part names the account,
/// as the service's tokens do.
struct SignIn {
    account: &'static str,
    token: String,
    pin: AccountSigningKeyPin,
}

fn sign_in(account: &'static str, digit: char) -> SignIn {
    SignIn {
        account,
        token: token(account, "first"),
        pin: AccountSigningKeyPin {
            key_id: format!("signing-key-{digit}"),
            ed25519_pubkey_hex: digit.to_string().repeat(64),
        },
    }
}

fn token(account: &str, seal: &str) -> String {
    let claims = serde_json::json!({
        "account_id": account,
        "x25519_pubkey_hex": "11".repeat(32),
        "token_id": "01J4K9M3T2D0RZ1P1A9P7D6V5Q",
        "token_version": "1",
        "expires_at_ms": "4102444800000",
    });
    format!("{}.{seal}", URL_SAFE_NO_PAD.encode(claims.to_string()))
}

const FIRST: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
const SECOND: &str = "01BX5ZZKBKACTAV9WEVGEMMVRZ";

fn publish<S: CredentialStore>(rule: &Rule, store: &S, sign_in: &SignIn) {
    rule.ok(
        "publish_sign_in",
        store.publish_sign_in(sign_in.token.clone(), sign_in.pin.clone()),
    );
}

fn renew<S: CredentialStore>(rule: &Rule, store: &S, from: &str, to: &str) -> bool {
    rule.ok("renew", store.renew(from, to.into()))
}

fn check_token<S: CredentialStore>(rule: &Rule, store: &S, expected: &str, when: &str) {
    let token = rule.ok("renewal_token", store.renewal_token());
    // The tokens are made up here, so a failure may show them.
    rule.check(token == expected, || {
        format!("{when}, the token should be {expected:?}, and it was {token:?}.")
    });
}

fn check_account<S: CredentialStore>(rule: &Rule, store: &S, expected: &SignIn, when: &str) {
    let given = rule.ok("account_pin", store.account_pin());
    let expected = Some((expected.account.to_owned(), expected.pin.clone()));
    rule.check(given == expected, || {
        format!("{when}, the account and its key should be {expected:?}, and they were {given:?}.")
    });
}

/// [`CredentialStore::publish_sign_in`] has saved the token, the account and
/// the account's key before it returns.
pub fn a_sign_in_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_sign_in_is_there_after_a_reopen",
        text: "publish_sign_in has saved the token together with the account and its signing key \
               before it returns.",
    };
    let first = sign_in(FIRST, '1');
    publish(&rule, &*files.open(), &first);
    let store = files.open();
    check_token(&rule, &*store, &first.token, "after a reopen");
    check_account(&rule, &*store, &first, "after a reopen");
}

/// A second sign-in replaces everything of the first.
pub fn a_new_sign_in_replaces_the_token_and_the_account<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_new_sign_in_replaces_the_token_and_the_account",
        text: "a second publish_sign_in replaces the token, the account and its signing key \
               together. A token next to the key of another account must never be read.",
    };
    let store = files.open();
    let second = sign_in(SECOND, '2');
    publish(&rule, &*store, &sign_in(FIRST, '1'));
    publish(&rule, &*store, &second);
    check_token(&rule, &*store, &second.token, "after a second sign-in");
    check_account(&rule, &*store, &second, "after a second sign-in");
}

/// [`CredentialStore::renew`] has saved the new token before it returns true.
pub fn a_renewal_is_there_after_a_reopen<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_renewal_is_there_after_a_reopen",
        text:
            "renew returns true only when the new token is saved. The service may refuse the old \
               one from then on.",
    };
    let first = sign_in(FIRST, '1');
    let renewed = token(FIRST, "renewed");
    let store = files.open();
    publish(&rule, &*store, &first);
    let accepted = renew(&rule, &*store, &first.token, &renewed);
    rule.check(accepted, || {
        "it refused a renewal of the token that it had.".into()
    });
    check_token(&rule, &*store, &renewed, "after a renewal");
    drop(store);
    check_token(
        &rule,
        &*files.open(),
        &renewed,
        "after a renewal and a reopen",
    );
}

/// [`CredentialStore::renew`] changes nothing if the store has another token
/// than the one that was renewed.
pub fn a_renewal_with_the_wrong_old_token_changes_nothing<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_renewal_with_the_wrong_old_token_changes_nothing",
        text: "renew returns false and keeps the token if the saved one isn't the expected one, \
               because someone has signed in again since.",
    };
    let store = files.open();
    let first = sign_in(FIRST, '1');
    publish(&rule, &*store, &first);
    let accepted = renew(
        &rule,
        &*store,
        &token(FIRST, "older"),
        &token(FIRST, "renewed"),
    );
    rule.check(!accepted, || {
        "it accepted the renewal of a token that it didn't have.".into()
    });
    check_token(&rule, &*store, &first.token, "after the refused renewal");
}

/// [`CredentialStore::renew`] replaces only the token.
pub fn a_renewal_keeps_the_account<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_renewal_keeps_the_account",
        text: "renew replaces only the token and keeps the account and its signing key.",
    };
    let store = files.open();
    let first = sign_in(FIRST, '1');
    publish(&rule, &*store, &first);
    renew(&rule, &*store, &first.token, &token(FIRST, "renewed"));
    check_account(&rule, &*store, &first, "after a renewal");
}

/// [`CredentialStore::persist_renewal`] never brings back a renewed token of an
/// earlier sign-in.
pub fn a_new_sign_in_wins_over_an_earlier_renewal<F>(files: &F)
where
    F: StoreFiles<Store: CredentialStore>,
{
    let rule = Rule {
        name: "a_new_sign_in_wins_over_an_earlier_renewal",
        text: "after a new sign-in, persist_renewal must not bring back the renewed token of the \
               earlier one.",
    };
    let store = files.open();
    let (first, second) = (sign_in(FIRST, '1'), sign_in(SECOND, '2'));
    publish(&rule, &*store, &first);
    renew(&rule, &*store, &first.token, &token(FIRST, "renewed"));
    publish(&rule, &*store, &second);
    rule.ok("persist_renewal", store.persist_renewal());
    check_token(&rule, &*store, &second.token, "after a new sign-in");
}

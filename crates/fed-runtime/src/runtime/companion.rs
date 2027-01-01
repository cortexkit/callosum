use cortexkit_fed_client::approvals::add_computer::{
    AddClient, CompanionAuthorization, Failure, Platform, RefusalKind,
};
use fed_core::causes::{self, Cause, Causes};
use serde::Deserialize;
use subc_client_rs::HandlerOutcome;
use tokio_util::sync::CancellationToken;

use super::RendezvousRuntime;
use crate::{blocking::run_blocking, sharing::error, trust_confirmation};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    device_key: String,
    ed25519_key: String,
}

fn refusal(code: &str, message: &str, cause: Cause) -> HandlerOutcome {
    HandlerOutcome::ErrorWithDetail {
        code: code.into(),
        message: message.into(),
        detail: Causes::from(cause).add_to_detail(None),
    }
}

fn not_added_by_code() -> HandlerOutcome {
    refusal(
        "not_added_by_code",
        "this computer wasn't added with a code",
        causes::companion_not_added_by_code(),
    )
}

fn not_accepted() -> HandlerOutcome {
    refusal(
        "not_accepted",
        "press Continue to finish adding this computer",
        causes::companion_not_accepted(),
    )
}

/// The account won't allow an app here any more, so `devices_read` stops offering it. If that
/// can't be saved, the app only asks once more.
async fn remember_refusal(shared: &std::sync::Arc<super::Shared>) {
    let shared = std::sync::Arc::clone(shared);
    let saved = run_blocking("companion refusal", move || {
        shared.store.companion_refused(shared.keypair.public())
    })
    .await;
    if !matches!(saved, Ok(Ok(()))) {
        tracing::warn!(target: "runtime",
            "could not save that the account allows no app of this computer any more");
    }
}

fn finish(result: Result<CompanionAuthorization, Failure>) -> HandlerOutcome {
    match result {
        Ok(reply) => HandlerOutcome::Response(serde_json::to_vec(&reply).expect("serialize reply")),
        Err(Failure::Refused(refused)) => match refused.kind {
            RefusalKind::CompanionNotAllowed => refusal(
                "companion_not_allowed",
                "sign in to Alfonso as usual",
                causes::companion_not_allowed(),
            ),
            kind => {
                let reason = match &kind {
                    RefusalKind::NotOffered => "not_found",
                    RefusalKind::BadRequest => "bad_request",
                    RefusalKind::InvalidRequest => "invalid_request",
                    RefusalKind::AuthFailed => "auth_failed",
                    RefusalKind::DeviceTokenExpired => "device_token_expired",
                    RefusalKind::Revoked => "revoked",
                    RefusalKind::AccountDeleted => "account_deleted",
                    RefusalKind::AccountNotActive => "account_not_active",
                    RefusalKind::RateLimited => "rate_limited",
                    RefusalKind::Unknown(code) => code,
                    _ => "account_refused",
                };
                let mut detail = serde_json::json!({"reason": reason});
                if let Some(after) = refused.retry_after {
                    detail["retry_after_s"] = after.as_secs().into();
                }
                HandlerOutcome::ErrorWithDetail {
                    code: "fed_companion_refused".into(),
                    message: "the account service refused to enroll Alfonso".into(),
                    detail,
                }
            }
        },
        Err(Failure::UpdateRequired) => error(
            "fed_update_required",
            "update Connected Devices to enroll Alfonso",
        ),
        Err(Failure::Transport | Failure::NotSent) => refusal(
            "fed_account_unreachable",
            "the account service could not be reached",
            causes::account_unreachable(None),
        ),
        Err(_) => error(
            "fed_companion_refused",
            "the account service returned an unusable answer",
        ),
    }
}

pub async fn handle(
    runtime: Option<&RendezvousRuntime>,
    app_route: Option<CancellationToken>,
    params: &serde_json::Value,
    ended: impl std::future::Future<Output = ()>,
) -> HandlerOutcome {
    let route = match trust_confirmation::trusted_desktop_route(app_route) {
        Ok(route) => route,
        Err(refusal) => return refusal,
    };
    let malformed = || error("fed_bad_request", "expected the app's two public keys");
    let Ok(params) = serde_json::from_value::<Params>(params.clone()) else {
        return malformed();
    };
    let (mut device, mut ed25519) = ([0; 32], [0; 32]);
    if hex::decode_to_slice(params.device_key, &mut device).is_err()
        || hex::decode_to_slice(params.ed25519_key, &mut ed25519).is_err()
    {
        return malformed();
    }
    let Some(runtime) = runtime else {
        return error("fed_not_ready", "the account connection is not ready");
    };
    let shared = runtime.shared.clone();
    let Some(config) = shared.profile.rendezvous.as_ref() else {
        return error("fed_not_ready", "the account connection is not ready");
    };
    let Ok(client) = AddClient::new(config) else {
        return error("fed_not_ready", "the account connection is not ready");
    };
    let platform = match std::env::consts::OS {
        "macos" => Platform::Macos,
        "linux" => Platform::Linux,
        "windows" => Platform::Windows,
        _ => return error("fed_not_supported", "this platform cannot enroll Alfonso"),
    };
    let work = async {
        let current = run_blocking("companion enrollment state", move || {
            let secrets = shared.secrets().map_err(|_| ())?;
            let token = secrets.token().ok();
            let accepted = shared
                .store
                .companion_acceptance(shared.keypair.public())
                .map_err(|_| ())?;
            // Don't use a token read for another enrollment if the account was
            // changed while the approval was being checked.
            if token != secrets.token().ok() {
                return Err(());
            }
            Ok((token, accepted))
        })
        .await;
        match current {
            Ok(Ok((_, None))) => not_added_by_code(),
            Ok(Ok((_, Some(false)))) => not_accepted(),
            Ok(Ok((Some(token), Some(true)))) => {
                let result = client
                    .companion(&token, device, ed25519, platform)
                    .await
                    .result;
                if let Err(Failure::Refused(refused)) = &result {
                    if refused.kind == RefusalKind::CompanionNotAllowed {
                        remember_refusal(&runtime.shared).await;
                    }
                }
                finish(result)
            }
            _ => error("fed_not_ready", "the account connection is not ready"),
        }
    };
    tokio::select! { biased;
        () = route.cancelled() => crate::sharing::app_only(),
        () = ended => error("fed_not_ready", "the request ended"),
        result = work => result,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_fed_client::approvals::add_computer::Refusal;
    use serde_json::{json, Value};
    use std::future::pending;

    #[tokio::test]
    async fn companion_authorize_requires_a_live_desktop_and_matches_samples() {
        let params = json!({"device_key": "bc8a298d0aa534f658f2f372a135e3eafa68521e2e6d202eba4f6716b91f1139",
            "ed25519_key": "54005241fe9c9712019eb9f93e9d2d5a51f9104e280eb98bc95057ad21c8ab53"});
        let closed = CancellationToken::new();
        closed.cancel();
        let denied = handle(None, None, &params, pending()).await;
        assert!(
            matches!(&denied, HandlerOutcome::Error{code, ..} | HandlerOutcome::ErrorWithDetail{code, ..} if code == crate::sharing::APP_ONLY)
        );
        let expired = handle(None, Some(closed), &params, pending()).await;
        assert!(
            matches!(&expired, HandlerOutcome::Error{code, ..} | HandlerOutcome::ErrorWithDetail{code, ..} if code == crate::sharing::APP_ONLY)
        );
        let unready = handle(None, Some(CancellationToken::new()), &params, pending()).await;
        assert!(matches!(&unready, HandlerOutcome::Error{code, ..} if code == "fed_not_ready"));
        let malformed = handle(
            None,
            Some(CancellationToken::new()),
            &json!({"device_key": "not a public key"}),
            pending(),
        )
        .await;
        assert!(matches!(&malformed, HandlerOutcome::Error{code, ..} if code == "fed_bad_request"));

        let success = finish(Ok(CompanionAuthorization {
            companion_authorization: "ck-companion-v1.example-not-a-bearer".into(),
            expires_at_ms: "1924952700000".into(),
        }));
        let disallowed = finish(Err(Failure::Refused(Refusal {
            kind: RefusalKind::CompanionNotAllowed,
            retry_after: None,
        })));
        let cases = [
            ("ordinary enrollment", not_added_by_code()),
            ("Continue has not been pressed", not_accepted()),
            ("the account can't add Alfonso without approval", disallowed),
            ("a short-lived enrollment authorization", success),
        ].into_iter().map(|(name, reply)| {
            let reply: Value = match reply {
                HandlerOutcome::Response(body) => serde_json::from_slice(&body).unwrap(),
                HandlerOutcome::ErrorWithDetail { code, detail, message } => json!({"code": code, "message": message, "detail": detail}),
                other => panic!("expected a terminal companion response: {other:?}"),
            };
            json!({"name": name, "method": crate::COMPANION_AUTHORIZE_OPERATION, "params": params, "reply": reply})
        }).collect::<Vec<_>>();
        let output = serde_json::to_string_pretty(&json!({"cases": cases})).unwrap() + "\n";
        if let Some(path) = std::env::var_os("WRITE_OWN_ALFONSO_COMPANION_VECTORS") {
            std::fs::write(path, output).unwrap();
        } else {
            let path = concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../test-vectors/own-alfonso-v1/companion.json"
            );
            assert_eq!(output, std::fs::read_to_string(path).unwrap());
        }
    }
}

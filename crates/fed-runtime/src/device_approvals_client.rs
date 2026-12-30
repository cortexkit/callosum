use super::*;
use crate::cli::device_approval::{
    removal_list, submit_enrollment_action, submit_removal_action, Failure, Http,
};

fn failure(_: impl std::fmt::Display) -> HandlerOutcome {
    // Cloud bodies and credential diagnostics must not leak tokens into daemon replies.
    error(
        "fed_target_unavailable",
        "device approval cloud or credential request failed; retry later",
    )
}

/// What `ck callosum devices` prints for a refusal of the account service.
fn refusal_message(cloud_code: &str) -> String {
    let is_code = (1..=64).contains(&cloud_code.len())
        && cloud_code
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'));
    match cloud_code {
        // On these routes the code means only this (rdv-wire §3.6), and waiting
        // doesn't help, although the reply names a time.
        "activation_pending" => "Your account has no room for another device. \
            Remove one you don't use, then approve this one again."
            .into(),
        code if is_code => format!("the account service refused the request ({code})"),
        _ => "the account service refused the request".into(),
    }
}

fn cloud_failure(e: Failure) -> HandlerOutcome {
    match e {
        Failure::Refusal {
            code,
            status,
            retry,
        } => HandlerOutcome::ErrorWithDetail {
            code: "fed_device_approval_refused".into(),
            message: refusal_message(&code),
            detail: json!({"cloud_code":code,"http_status":status,"retry_after_s":retry}),
        },
        Failure::Unconfirmed => unconfirmed("fed_target_unavailable"),
        other => failure(other),
    }
}

/// The list of joins as the service sent it. Each entry is read by itself.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollments {
    enrollments: Vec<Value>,
    #[serde(deserialize_with = "Option::deserialize")]
    cursor: Option<String>,
}

/// The states in which nobody can answer a join or a removal any more.
const SETTLED: [&str; 6] = [
    "active",
    "cancelled",
    "retiring",
    "removed",
    "rotated",
    "superseded",
];

impl PendingList {
    /// Count an entry that failed its checks. The service lists past removals as well, and what is
    /// over by its state asks nothing of the person.
    fn set_aside(&mut self, kind: &'static str, row: &Value, id: &str) {
        let is_settled = row["state"]
            .as_str()
            .is_some_and(|state| SETTLED.contains(&state));
        if !is_settled {
            self.unreadable.push(UnreadableRow {
                kind,
                id: row[id].as_str().map(str::to_owned),
            });
        }
    }
}

impl Cloud {
    fn session(&self) -> Result<(Http, String, String), HandlerOutcome> {
        let credential = self.secrets.authentication_credential().map_err(failure)?;
        self.session_with(credential)
    }

    fn session_with(
        &self,
        credential: crate::rdv_control::RendezvousCredential,
    ) -> Result<(Http, String, String), HandlerOutcome> {
        #[derive(Deserialize)]
        struct Identity {
            account_id: String,
            x25519_pubkey_hex: String,
        }
        let identity: Identity =
            crate::rdv_renew::decode_token_claims(&credential.device_token).map_err(failure)?;
        identity
            .account_id
            .parse::<fed_core::rdv::device_approval::Ulid>()
            .map_err(failure)?;
        if identity.x25519_pubkey_hex != self.device.public().to_hex() {
            return Err(error(
                "fed_target_unavailable",
                "credential does not belong to this computer",
            ));
        }
        let mut base = reqwest::Url::parse(&self.control).map_err(failure)?;
        let scheme = match base.scheme() {
            "wss" | "https" => "https",
            "ws" | "http" => "http",
            _ => {
                return Err(error(
                    "fed_target_unavailable",
                    "unsupported rendezvous URL scheme",
                ))
            }
        };
        base.set_scheme(scheme)
            .map_err(|_| error("fed_target_unavailable", "invalid rendezvous URL"))?;
        base.set_path("/");
        base.set_query(None);
        base.set_fragment(None);
        Ok((
            Http::new(base.as_str()).map_err(cloud_failure)?,
            credential.device_token,
            identity.account_id,
        ))
    }
}
impl Backend for Cloud {
    async fn renew(&self, rejected: &str) -> Result<(), HandlerOutcome> {
        // Validate ownership before possession renewal can sign anything.
        let this = self.clone();
        crate::blocking::run_blocking("device approval session", move || {
            this.session().map(|_| ())
        })
        .await
        .map_err(failure)??;
        self.renewal.check_for_approval_after_rejection(rejected).await.map_err(|refusal| {
            HandlerOutcome::ErrorWithDetail {
                code: "fed_device_approval_refused".into(),
                message: refusal_message(refusal.code),
                detail: json!({"cloud_code":refusal.code,"http_status":refusal.status,"retry_after_s":refusal.retry_after_s}),
            }
        })
    }
    async fn pending(&self) -> Result<PendingList, RequestFailure> {
        let this = self.clone();
        crate::blocking::run_blocking("device approval read", move || {
            let Some(credential) = this
                .secrets
                .optional_authentication_credential()
                .map_err(failure)?
            else {
                return Ok(PendingList::default());
            };
            let (http, token, account) = this.session_with(credential)?;
            let approvals: Enrollments = http
                .request("v1/device/approvals", Some(&token), None)
                .map_err(|error| RequestFailure::for_bearer(cloud_failure(error), &token))?
                .value;
            if approvals.cursor.is_some() {
                return Err(error(
                    "fed_target_unavailable",
                    "approvals returned a non-null cursor",
                )
                .into());
            }
            let removals = removal_list(&http, &token)
                .map_err(|error| RequestFailure::for_bearer(cloud_failure(error), &token))?;
            let mut list = PendingList {
                account: Some(account.clone()),
                ..PendingList::default()
            };
            for row in approvals.enrollments {
                let view = serde_json::from_value::<EnrollmentView>(row.clone())
                    .ok()
                    .filter(|view| view.account == account && view.validate().is_ok());
                match view {
                    Some(view) if view.state == "pending" => list.rows.push(Pending::Join(view)),
                    Some(_) => {}
                    None => list.set_aside("join", &row, "enrollment_id"),
                }
            }
            for row in removals {
                let view = serde_json::from_value::<RemovalView>(row.clone())
                    .ok()
                    .filter(|view| view.account == account && view.validate().is_ok());
                if let (Some(observe), Some(view)) = (&this.removal_view_observer, &view) {
                    observe(view);
                }
                match view {
                    Some(view) if view.state == "pending" => list.rows.push(Pending::Removal(view)),
                    Some(_) => {}
                    None => list.set_aside("removal", &row, "removal_id"),
                }
            }
            Ok(list)
        })
        .await
        .map_err(failure)?
    }
    fn validate_answer(&self, pending: &Pending, approve: bool) -> Result<(), HandlerOutcome> {
        if let Pending::Removal(v) = pending {
            if approve
                && v.kind == "rotate-token"
                && v.target_roster == "rendezvous"
                && v.target_device_id == self.device.public().to_hex()
            {
                return Err(error(
                    "fed_bad_request",
                    "self rotation needs another active device or the protected wait",
                ));
            }
        }
        Ok(())
    }
    async fn submit(&self, pending: Pending, approve: bool) -> Result<Pending, HandlerOutcome> {
        // Action signatures follow validation and consent. Possession renewal is
        // independent, and runs only if the service refuses an expired token.
        match self.submit_once(pending.clone(), approve).await {
            Err(RequestFailure {
                rejected: Some(rejected),
                ..
            }) => {
                self.renew(&rejected).await?;
                self.submit_once(pending, approve)
                    .await
                    .map_err(|error| error.outcome)
            }
            result => result.map_err(|error| error.outcome),
        }
    }
}

impl Cloud {
    async fn submit_once(
        &self,
        pending: Pending,
        approve: bool,
    ) -> Result<Pending, RequestFailure> {
        let this = self.clone();
        crate::blocking::run_blocking("device approval action", move || {
            let (http, token, _) = this.session()?;
            let approved = match &pending {
                Pending::Join(v) if approve => v
                    .x25519_pubkey_hex
                    .as_deref()
                    .and_then(|key| fed_core::identity::PublicKey::from_hex(key).ok())
                    .map(|device| (v.account.clone(), device, v.enrollment_id.clone())),
                _ => None,
            };
            let answered = match pending {
                Pending::Join(v) => submit_enrollment_action(
                    &http,
                    &token,
                    &this.device,
                    &v,
                    if approve { "approve" } else { "cancel" },
                )
                .map(Pending::Join),
                Pending::Removal(v) => submit_removal_action(
                    &http,
                    &token,
                    &this.device,
                    &v,
                    if approve { "authorize" } else { "cancel" },
                )
                .map(Pending::Removal),
            }
            .map_err(|error| RequestFailure::for_bearer(cloud_failure(error), &token))?;
            if let Some((account, device, enrollment_id)) = approved {
                // The service has let the device in, so a failure here must not
                // be reported as a failed approval.
                if let Err(error) = this.secrets.store().rdv_join_approved_here(
                    &account,
                    device,
                    &enrollment_id,
                ) {
                    tracing::warn!(target: "callosum", %error,
                        "could not save that this computer approved a device; `ck callosum devices` will ask about it");
                }
            }
            Ok(answered)
        })
        .await
        .map_err(failure)?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_account_is_told_apart_from_a_busy_service() {
        let refused = |code: &str| {
            let HandlerOutcome::ErrorWithDetail {
                code: outer,
                message,
                detail,
            } = cloud_failure(Failure::Refusal {
                code: code.into(),
                status: 503,
                retry: 60,
            })
            else {
                panic!("a refusal keeps its detail")
            };
            assert_eq!(outer, "fed_device_approval_refused");
            assert_eq!(
                detail,
                json!({"cloud_code": code, "http_status": 503, "retry_after_s": 60})
            );
            message
        };
        assert_eq!(
            refused("activation_pending"),
            "Your account has no room for another device. Remove one you don't use, then approve \
             this one again."
        );
        assert_eq!(
            refused("approval_unavailable"),
            "the account service refused the request (approval_unavailable)"
        );
        assert_eq!(
            refused("Not a code\u{1b}[31m"),
            "the account service refused the request"
        );
    }

    /// Only a signed decision that went out may have counted. For everything else, trying
    /// again later is the right advice.
    #[test]
    fn only_a_decision_that_went_out_is_unconfirmed() {
        assert!(matches!(
            cloud_failure(Failure::Unconfirmed),
            HandlerOutcome::ErrorWithDetail { code, message, detail }
                if code == "fed_target_unavailable"
                    && message == UNCONFIRMED
                    && detail == json!({"reason": "unconfirmed"})
        ));
        for failure in [
            Failure::Unsent,
            Failure::Transport,
            Failure::Invalid("bad".into()),
        ] {
            assert!(matches!(
                cloud_failure(failure),
                HandlerOutcome::Error { code, message }
                    if code == "fed_target_unavailable" && message.ends_with("; retry later")
            ));
        }
    }
}

//! Link requests use the account origin and transport shared with removal.

use super::{decode, Codes, Failure, RemovalClient, Route};
use reqwest::header::CACHE_CONTROL;
use serde::Deserialize;
use serde_json::json;

pub(super) const REFUSALS: Codes = &[
    (401, "auth_failed"),
    (401, "signature_invalid"),
    (401, "machine_revoked"),
    (403, "machine_revoked"),
    (403, "account_not_active"),
    (403, "account_deleted"),
    (403, "device_pending"),
    (404, "link_target_not_found"),
    (409, "former_half_in_use"),
    (409, "removal_pending"),
    (409, "challenge_expired"),
    (503, "account_check_unavailable"),
];

#[derive(Deserialize)]
pub struct Challenge {
    pub challenge: String,
    pub account_id: String,
    pub key_id: String,
    pub device_id: String,
    pub linked: bool,
    #[serde(rename = "expires_at_ms")]
    _expires_at_ms: u64,
}

#[derive(Deserialize)]
pub struct Receipt {
    pub linked: Entry,
    pub separated: Vec<Entry>,
}

#[derive(Deserialize)]
pub struct Entry {
    pub roster: Roster,
    pub device_id: String,
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Roster {
    Rendezvous,
    Machine,
}

impl RemovalClient {
    pub async fn computer_link_challenge(
        &self,
        token: &str,
        device_id: &str,
    ) -> Result<Challenge, Failure> {
        let route = Route::ComputerLinkChallenge;
        let request = self
            .account_request(route)
            .bearer_auth(token)
            .header(CACHE_CONTROL, "no-store")
            .json(&json!({"device_id": device_id}));
        self.send(route, request, |_, body| decode(body))
            .await
            .result
    }

    pub async fn computer_link(
        &self,
        token: &str,
        challenge: &str,
        signature: &str,
    ) -> Result<Receipt, Failure> {
        let route = Route::ComputerLink;
        let request = self
            .account_request(route)
            .bearer_auth(token)
            .header(CACHE_CONTROL, "no-store")
            .json(&json!({"challenge": challenge, "signature": signature}));
        self.send(route, request, |_, body| decode(body))
            .await
            .result
    }
}

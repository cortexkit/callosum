use super::deserialize_non_null_option;
use serde::Deserialize;

#[derive(Deserialize)]
pub(super) struct FixtureLimits {
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub max_body_bytes: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub max_in_flight: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub max_subscriptions: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub keepalive_interval_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub default_deadline_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub ledger_retention_grace_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub max_ledger_rows_per_peer: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub max_ledger_bytes_per_peer: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub ledger_dispatch_max_ms: Option<u64>,
    #[serde(default, deserialize_with = "deserialize_non_null_option")]
    pub reconnect_grace_ms: Option<u64>,
}

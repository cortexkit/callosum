//! Callosum's daemon-managed, user-only connection and retention settings.

use std::{
    path::{Path, PathBuf},
    sync::OnceLock,
};

use fed_core::profile::{
    derived_ledger_dispatch_max_ms, normalize_control_url, validate_relay_base_url,
    DEFAULT_KEEPALIVE_MS,
};
use serde_json::{json, Value};
use subc_client_rs::config::{
    ApplyKind, ConfigAvailability, ConfigDeclareRequest, ConfigError, ConfigReviewRefusal,
    ConfigReviewReply, ConfigReviewRequest, ConfigState, ConfigView, FieldChange, Layer,
    LayerValue, RecordedValue, Schema, ValidationContext,
};
use tokio::sync::watch;

pub const SERVICE_URL: &str = "wss://rdv.cortexkit.io/v1/ws";
pub const RELAY_URL: &str = "wss://rdv.cortexkit.io";
/// Where Connected Devices accepts direct connections unless a person sets
/// another address: every network on this computer, on a fixed port so peers
/// can dial it again after a restart. An empty `/network/listen_address`
/// still means dial out only.
pub const DEFAULT_LISTEN_ADDRESS: &str = "0.0.0.0:7841";
const MODULE: &str = "callosum";
const MB: u64 = 1024 * 1024;
const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

/// The least technical Settings level that shows a setting. Simple holds the
/// choices a person makes about privacy and safety, Advanced the network and
/// retention choices of someone setting up connections, and Expert what only
/// matters when something doesn't work.
#[derive(Clone, Copy)]
enum Level {
    Simple,
    Advanced,
    Expert,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Self::Simple => "simple",
            Self::Advanced => "advanced",
            Self::Expert => "expert",
        }
    }
}

fn leaf(mut shape: Value, level: Level, title: &str, description: &str, apply: &str) -> Value {
    shape["title"] = json!(title);
    shape["description"] = json!(description);
    shape["x-ck-layers"] = json!(["user"]);
    shape["x-ck-apply"] = json!(apply);
    shape["x-ck-level"] = json!(level.as_str());
    shape
}

/// Whether "Verify it's you" guards a change of this setting. `false` is for a setting whose change
/// can't let anything do more, reach more, spend more or send data somewhere else.
fn guarded(mut shape: Value, guards: bool) -> Value {
    shape["x-ck-guards"] = json!(guards);
    shape
}

/// Never shown by an app: our own service addresses, and limits that only help us look for a
/// fault. The settings file still takes them, so a value that somebody has set keeps counting.
fn hidden(mut shape: Value) -> Value {
    shape["x-ck-hidden"] = json!(true);
    shape
}

fn integer(
    level: Level,
    title: &str,
    description: &str,
    default: u64,
    min: u64,
    max: u64,
    apply: &str,
) -> Value {
    leaf(
        json!({"type":"integer", "default":default, "minimum":min, "maximum":max}),
        level,
        title,
        description,
        apply,
    )
}

fn group(title: &str, properties: Value) -> Value {
    json!({"type":"object", "title":title, "unevaluatedProperties":false, "properties":properties})
}

pub fn document() -> Value {
    use Level::{Advanced, Expert, Simple};
    let mut root = group(
        "Connected Devices",
        json!({
            "network": group("Network", json!({
                "listen_address": guarded(leaf(json!({"type":"string", "default":DEFAULT_LISTEN_ADDRESS}), Advanced, "Listen address", "IP address and port for incoming device connections. Leave empty to dial out only.", "module_restart"), true),
                "announce_on_local_network": guarded(leaf(json!({"type":"boolean", "default":true}), Simple, "Announce on the local network", "Let other devices on this network discover this computer. The announcement is visible to anyone on the local network. Needs a listen address.", "module_restart"), true),
                "router_port_mapping": guarded(leaf(json!({"type":"boolean", "default":true}), Advanced, "Router port mapping (UPnP)", "Ask the router through UPnP to forward the listen port to this computer, so devices outside this network can connect directly. Needs a listen address.", "live"), true),
            })),
            "cloud": group("Cloud", json!({
                "service_url": hidden(guarded(leaf(json!({"type":"string", "default":SERVICE_URL}), Expert, "Service URL", "WebSocket URL of the cloud service that coordinates device connections.", "module_restart"), true)),
                "relay_url": hidden(guarded(leaf(json!({"type":"string", "default":RELAY_URL}), Expert, "Relay URL", "WebSocket base URL used when devices cannot connect directly.", "module_restart"), true)),
            })),
            // Both guarded: records that are pruned sooner no longer show what a device did.
            "audit": group("Audit", json!({
                "keep_days": guarded(integer(Advanced, "Days to keep audit records", "How many days to keep audit records before pruning.", 30, 1, 3_650, "live"), true),
                "max_records": hidden(guarded(integer(Expert, "Maximum audit records", "Number of audit records to keep before pruning the oldest records.", 500_000, 1_000, 100_000_000, "live"), true)),
            })),
            "devices": group("Devices", json!({
                "calls_at_once": hidden(guarded(integer(Expert, "Requests at once", "How many requests of one device connection can run at the same time.", 64, 1, 4096, "new_sessions"), false)),
                "live_watches": hidden(guarded(integer(Expert, "Live watches", "Maximum live watches per device connection.", 16, 1, 64, "new_sessions"), false)),
                "max_message_mb": hidden(guarded(integer(Expert, "Maximum message size (MB)", "Maximum message size in megabytes (1,048,576 bytes each) per device connection.", 16, 1, u32::MAX as u64 / MB, "new_sessions"), false)),
                "call_time_limit_minutes": hidden(guarded(integer(Advanced, "Request time limit (minutes)", "Time limit in minutes for a request between devices that sets no shorter one.", 5, 1, 60, "new_sessions"), false)),
                "reconnect_grace_seconds": hidden(guarded(integer(Expert, "Time to reconnect (seconds)", "How many seconds a device has to resume a lost connection. Until then, waiting requests are kept.", 90, 1, 300, "new_sessions"), false)),
                "change_records_keep_hours": hidden(guarded(integer(Expert, "Hours to keep change records", "How many hours per device to keep settled change records before pruning.", 24, 0, 8_760, "live"), false)),
                "change_records_max": hidden(guarded(integer(Expert, "Maximum change records", "Maximum number of change records retained per device.", 4096, 1, 1_000_000, "live"), false)),
                "change_records_max_mb": hidden(guarded(integer(Expert, "Maximum change-record storage (MB)", "Maximum change-record storage per device in megabytes (1,048,576 bytes each).", 256, 1, 65_536, "live"), false)),
                "quantum_safe_link": guarded(leaf(json!({"type":"boolean", "default":true}), Expert, "Quantum-safe connections", "Protect connections between your devices against recordings that a future quantum computer could open. Turn this off only if a device can't connect after an update.", "new_sessions"), true),
                "confirm_sharing_on": leaf(json!({"type":"boolean", "default":true, "x-ck-bound":"raise_only", "x-ck-ordering":[false, true]}), Simple, "Verify it's you to turn on sharing", "Ask you to verify it's you on this computer before a sharing switch turns on.", "live"),
                "confirm_hub_change": leaf(json!({"type":"boolean", "default":true, "x-ck-bound":"raise_only", "x-ck-ordering":[false, true]}), Advanced, "Verify it's you to change the main computer", "Ask you to verify it's you on this computer before the main computer is chosen or cleared.", "live"),
                "access_changes_from": leaf(json!({"type":"string", "enum":["computer", "app_only"], "default":"computer", "x-ck-bound":"raise_only", "x-ck-ordering":["computer", "app_only"]}), Simple, "Allow device access changes from", "Choose whether device access can be granted from this computer or only from the Alfonso app.", "live"),
            })),
            "remote_tools": group("Remote tools", json!({
                "enabled": leaf(json!({"type":"boolean", "default":true, "x-ck-bound":"lower_only", "x-ck-ordering":[false, true], "x-ck-safety":{"locked":{"value":false, "line":"Your tools on other computers are off"}}}), Simple, "Use tools on other computers", "Let agents on this computer use tools on your other paired computers.", "live"),
            })),
        }),
    );
    root["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    root
}

fn schema() -> &'static Schema {
    static SCHEMA: OnceLock<Schema> = OnceLock::new();
    SCHEMA.get_or_init(|| Schema::new(document()).expect("Callosum settings schema must be valid"))
}

pub fn user_file() -> Result<PathBuf, String> {
    let home = PathBuf::from(cortexkit_store_types::resolve_config_home());
    if !home.is_absolute() {
        return Err("Connected Devices settings require an absolute config home".into());
    }
    Ok(home.join("cortexkit/callosum.jsonc"))
}

pub fn declaration(path: &Path) -> ConfigDeclareRequest {
    ConfigDeclareRequest::new(document(), path.to_string_lossy(), vec![])
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DeveloperFlags {
    pub insecure_enrollment: bool,
    pub insecure_relay: bool,
    #[cfg(feature = "fault-hooks")]
    test_limits: TestLimits,
}

impl DeveloperFlags {
    pub fn from_env() -> Result<Self, String> {
        fn enabled(name: &str) -> bool {
            let enabled = std::env::var(name).is_ok_and(|value| value == "1");
            if enabled {
                tracing::warn!(target: "callosum", option = name,
                    "an insecure development option is enabled");
            }
            enabled
        }
        Ok(Self {
            insecure_enrollment: enabled("CALLOSUM_ALLOW_INSECURE_ENROLLMENT"),
            insecure_relay: enabled("CALLOSUM_ALLOW_INSECURE_RELAY"),
            #[cfg(feature = "fault-hooks")]
            test_limits: match std::env::var("CALLOSUM_TEST_LIMITS") {
                Ok(raw) => serde_json::from_str(&raw)
                    .map_err(|error| format!("invalid CALLOSUM_TEST_LIMITS: {error}"))?,
                Err(std::env::VarError::NotPresent) => TestLimits::default(),
                Err(error) => return Err(format!("invalid CALLOSUM_TEST_LIMITS: {error}")),
            },
        })
    }
}

#[cfg(feature = "fault-hooks")]
#[derive(Clone, Copy, Debug, Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TestLimits {
    max_in_flight: Option<u64>,
    max_subscriptions: Option<u64>,
    max_body_bytes: Option<u64>,
    keepalive_interval_ms: Option<u64>,
    default_deadline_ms: Option<u64>,
    reconnect_grace_ms: Option<u64>,
    ledger_dispatch_max_ms: Option<u64>,
    ledger_retention_grace_ms: Option<u64>,
    max_ledger_rows_per_peer: Option<u64>,
    max_ledger_bytes_per_peer: Option<u64>,
}

#[cfg(feature = "fault-hooks")]
impl TestLimits {
    fn apply(self, mut settings: Settings) -> Settings {
        macro_rules! override_fields {
            ($group:ident { $($field:ident),* $(,)? }) => {
                $(if let Some(value) = self.$field { settings.$group.$field = value; })*
            };
        }
        override_fields!(links {
            max_in_flight,
            max_subscriptions,
            max_body_bytes,
            keepalive_interval_ms,
            default_deadline_ms,
            reconnect_grace_ms
        });
        settings.links.ledger_dispatch_max_ms = self
            .ledger_dispatch_max_ms
            .unwrap_or_else(|| derived_ledger_dispatch_max_ms(settings.links.default_deadline_ms));
        override_fields!(live {
            ledger_retention_grace_ms,
            max_ledger_rows_per_peer,
            max_ledger_bytes_per_peer
        });
        settings
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestartSettings {
    pub listen_addr: Option<String>,
    pub mdns_advertise: bool,
    pub control_url: String,
    pub relay_url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkLimits {
    pub max_in_flight: u64,
    pub max_subscriptions: u64,
    pub max_body_bytes: u64,
    pub default_deadline_ms: u64,
    pub reconnect_grace_ms: u64,
    pub keepalive_interval_ms: u64,
    pub ledger_dispatch_max_ms: u64,
    /// Whether new connections take part in the second key exchange (fed-wire §3.11).
    pub quantum_safe_link: bool,
}

impl LinkLimits {
    pub fn keepalive_interval_ms(self) -> u64 {
        self.keepalive_interval_ms
    }

    pub fn ledger_dispatch_max_ms(self) -> u64 {
        self.ledger_dispatch_max_ms
    }

    pub(crate) fn update_peer(self, peer: &mut fed_core::profile::Peer) {
        peer.max_in_flight = self.max_in_flight;
        peer.max_subscriptions = self.max_subscriptions;
        peer.max_body_bytes = self.max_body_bytes;
        peer.default_deadline_ms = self.default_deadline_ms;
        peer.reconnect_grace_ms = self.reconnect_grace_ms;
        peer.keepalive_interval_ms = self.keepalive_interval_ms();
        peer.ledger_dispatch_max_ms = self.ledger_dispatch_max_ms();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveSettings {
    pub wan_port_mapping: bool,
    pub audit_retention_ms: u64,
    pub audit_max_rows: u64,
    pub ledger_retention_grace_ms: u64,
    pub max_ledger_rows_per_peer: u64,
    pub max_ledger_bytes_per_peer: u64,
    pub access: AccessSettings,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AccessChangesFrom {
    #[default]
    Computer,
    AppOnly,
}

impl AccessChangesFrom {
    pub fn allows_widening(self, from_app: bool) -> bool {
        self == Self::Computer || from_app
    }
}

pub fn app_only_refusal() -> subc_client_rs::HandlerOutcome {
    crate::sharing::error(
        "fed_app_only",
        "This computer's settings allow this change only from the Alfonso app.",
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessSettings {
    pub confirm_sharing_on: bool,
    pub confirm_hub_change: bool,
    pub access_changes_from: AccessChangesFrom,
    pub remote_tools_enabled: bool,
}

impl Default for AccessSettings {
    fn default() -> Self {
        Self {
            confirm_sharing_on: true,
            confirm_hub_change: true,
            access_changes_from: AccessChangesFrom::Computer,
            remote_tools_enabled: true,
        }
    }
}

impl AccessSettings {
    pub(crate) fn from_live(receiver: Option<&watch::Receiver<Option<Settings>>>) -> Self {
        receiver
            .and_then(|receiver| {
                receiver
                    .borrow()
                    .as_ref()
                    .map(|settings| settings.live.access)
            })
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    pub restart: RestartSettings,
    pub links: LinkLimits,
    pub live: LiveSettings,
}

pub async fn changed(receiver: &mut Option<watch::Receiver<Option<Settings>>>) {
    if let Some(receiver) = receiver {
        if receiver.changed().await.is_ok() {
            return;
        }
    }
    std::future::pending::<()>().await;
}

impl Default for Settings {
    fn default() -> Self {
        Self::validate(MODULE, None, DeveloperFlags::default()).expect("valid settings defaults")
    }
}

fn valid_listen_address(address: &str) -> bool {
    address.is_empty() || address.parse::<std::net::SocketAddr>().is_ok()
}

impl Settings {
    /// Validate the complete candidate before making it visible to any reader.
    pub fn validate(
        module: &str,
        value: Option<Value>,
        flags: DeveloperFlags,
    ) -> Result<Self, String> {
        let layers = value
            .into_iter()
            .map(|value| LayerValue::new(Layer::User, value))
            .collect::<Vec<_>>();
        let effective = schema()
            .review_tuple(&layers, &ValidationContext::new(module, None))
            .map_err(|error| format!("invalid settings at {}: {:?}", error.path, error.code))?
            .effective;
        Self::from_effective(&effective, flags)
    }

    fn from_effective(effective: &Value, flags: DeveloperFlags) -> Result<Self, String> {
        let string =
            |group: &str, key: &str| effective[group][key].as_str().expect("validated string");
        let number = |group: &str, key: &str| {
            let value = &effective[group][key];
            // JSON Schema accepts integral decimal spellings (for example 64.0),
            // but serde_json keeps their floating-point representation.
            value
                .as_u64()
                .or_else(|| {
                    let decimal = value.as_f64()?;
                    (decimal >= 0.0 && decimal < u64::MAX as f64 && decimal.fract() == 0.0)
                        .then_some(decimal as u64)
                })
                .ok_or_else(|| format!("/{group}/{key} must be a non-negative whole number"))
        };
        let boolean =
            |group: &str, key: &str| effective[group][key].as_bool().expect("validated boolean");
        let listen = string("network", "listen_address");
        if !valid_listen_address(listen) {
            return Err(
                "/network/listen_address must be an IP address with a port, or empty".into(),
            );
        }
        let control = string("cloud", "service_url");
        let control_url = normalize_control_url(control).map_err(|_| {
            "/cloud/service_url must be a secure WebSocket URL with path /v1/ws (ws is allowed only on loopback)".to_owned()
        })?;
        reqwest::Url::parse(&control_url).map_err(|_| "/cloud/service_url is not a valid URL")?;
        let relay_url = string("cloud", "relay_url");
        validate_relay_base_url(relay_url, flags.insecure_relay).map_err(|_| {
            "/cloud/relay_url must be a secure WebSocket URL without a query or fragment"
        })?;
        reqwest::Url::parse(relay_url).map_err(|_| "/cloud/relay_url is not a valid URL")?;
        let default_deadline_ms = number("devices", "call_time_limit_minutes")? * MINUTE;
        let settings = Self {
            restart: RestartSettings {
                listen_addr: (!listen.is_empty()).then(|| listen.into()),
                mdns_advertise: boolean("network", "announce_on_local_network"),
                control_url,
                relay_url: relay_url.trim_end_matches('/').into(),
            },
            links: LinkLimits {
                max_in_flight: number("devices", "calls_at_once")?,
                max_subscriptions: number("devices", "live_watches")?,
                max_body_bytes: number("devices", "max_message_mb")? * MB,
                default_deadline_ms,
                reconnect_grace_ms: number("devices", "reconnect_grace_seconds")? * SECOND,
                keepalive_interval_ms: DEFAULT_KEEPALIVE_MS,
                ledger_dispatch_max_ms: derived_ledger_dispatch_max_ms(default_deadline_ms),
                quantum_safe_link: boolean("devices", "quantum_safe_link"),
            },
            live: LiveSettings {
                wan_port_mapping: boolean("network", "router_port_mapping"),
                audit_retention_ms: number("audit", "keep_days")? * DAY,
                audit_max_rows: number("audit", "max_records")?,
                ledger_retention_grace_ms: number("devices", "change_records_keep_hours")? * HOUR,
                max_ledger_rows_per_peer: number("devices", "change_records_max")?,
                max_ledger_bytes_per_peer: number("devices", "change_records_max_mb")? * MB,
                access: AccessSettings {
                    confirm_sharing_on: boolean("devices", "confirm_sharing_on"),
                    confirm_hub_change: boolean("devices", "confirm_hub_change"),
                    access_changes_from: match string("devices", "access_changes_from") {
                        "computer" => AccessChangesFrom::Computer,
                        "app_only" => AccessChangesFrom::AppOnly,
                        _ => unreachable!("validated access source"),
                    },
                    remote_tools_enabled: boolean("remote_tools", "enabled"),
                },
            },
        };
        #[cfg(feature = "fault-hooks")]
        let settings = flags.test_limits.apply(settings);
        Ok(settings)
    }
}

fn parse_jsonc(bytes: &[u8]) -> Result<Value, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    let json = subc_jsonc::jsonc_to_json(text).map_err(|error| error.to_string())?;
    fed_core::strict_json::parse(json.as_bytes()).map_err(|error| error.to_string())
}

fn review_fields(
    module: &str,
    request: &ConfigReviewRequest,
    flags: DeveloperFlags,
) -> Result<Vec<FieldChange>, String> {
    let mut layers = Vec::new();
    for snapshot in &request.layers {
        if snapshot.layer.known_layer() != Some(Layer::User) || snapshot.project_id.is_some() {
            return Err("Connected Devices settings accept only the user layer".into());
        }
        if let Some(bytes) = &snapshot.bytes {
            layers.push(LayerValue::new(Layer::User, parse_jsonc(bytes)?));
        }
    }
    let tuple = schema()
        .review_tuple(&layers, &ValidationContext::new(module, None))
        .map_err(|error| format!("invalid settings at {}: {:?}", error.path, error.code))?;
    Settings::from_effective(&tuple.effective, flags)?;
    let doc = document();
    let mut fields = Vec::new();
    for (group, node) in doc["properties"].as_object().expect("groups") {
        for (key, leaf) in node["properties"].as_object().expect("leaves") {
            let path = format!("/{group}/{key}");
            let old = request
                .base
                .as_ref()
                .and_then(|base| base.effective.pointer(&path));
            let new = tuple.effective.pointer(&path);
            let old_source = request
                .base
                .as_ref()
                .and_then(|base| base.sources.get(&path))
                .copied()
                .unwrap_or(Layer::Default);
            let new_source = tuple.sources.get(&path).copied().unwrap_or(Layer::Default);
            if old == new && old_source == new_source {
                continue;
            }
            let apply = match leaf["x-ck-apply"].as_str() {
                Some("live") => ApplyKind::Live,
                Some("new_sessions") => ApplyKind::NewSessions,
                Some("module_restart") => ApplyKind::ModuleRestart,
                _ => unreachable!("unknown Callosum apply kind"),
            };
            let mut field = FieldChange::new(
                module,
                path,
                RecordedValue::new(old.cloned().unwrap_or(Value::Null)),
                RecordedValue::new(new.cloned().unwrap_or(Value::Null)),
                apply,
            );
            field.old_source = old_source;
            field.new_source = new_source;
            fields.push(field);
        }
    }
    Ok(fields)
}

pub fn review(
    module: &str,
    request: &ConfigReviewRequest,
    flags: DeveloperFlags,
) -> ConfigReviewReply {
    match review_fields(module, request, flags) {
        Ok(fields) => ConfigReviewReply::new(fields, vec![]),
        Err(reason) => ConfigReviewReply::new(
            vec![],
            vec![ConfigReviewRefusal::new(
                "value_invalid",
                vec![],
                vec![reason],
            )],
        ),
    }
}

/// A single snapshot is shared by the independent runtime consumers. Validation
/// never changes it, and observers cannot see a mix of old and new values.
pub struct ActiveSettings {
    active: watch::Sender<Option<Settings>>,
    delivery: watch::Sender<Option<Delivery>>,
    first_delivery: OnceLock<Delivery>,
    /// The answer that decides the start, or the newest refusal until there is one.
    start: watch::Sender<Option<Delivery>>,
    flags: DeveloperFlags,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Delivery {
    Files,
    Unstamped,
    Active,
    Pending,
    Gated,
    /// The answer is that there are no settings to use: the service refused
    /// them, or Connected Devices can't apply them.
    Failed(SettingsFailure),
    /// Nothing is known about the settings: no answer came in time, it can't be
    /// read, or the connection was closed.
    Unanswered(SettingsFailure),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SettingsFailure {
    pub code: String,
    pub message: String,
}

impl Delivery {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Unstamped => "unstamped",
            Self::Active => "active",
            Self::Pending => "pending",
            Self::Gated => "gated",
            Self::Failed(_) | Self::Unanswered(_) => "failed",
        }
    }

    pub fn failure(&self) -> Option<&SettingsFailure> {
        match self {
            Self::Failed(failure) | Self::Unanswered(failure) => Some(failure),
            _ => None,
        }
    }
}

impl ActiveSettings {
    pub fn new(flags: DeveloperFlags) -> Self {
        Self {
            active: watch::Sender::new(None),
            delivery: watch::Sender::new(None),
            first_delivery: OnceLock::new(),
            start: watch::Sender::new(None),
            flags,
        }
    }

    pub fn subscribe(&self) -> watch::Receiver<Option<Settings>> {
        self.active.subscribe()
    }

    pub fn delivery(&self) -> watch::Receiver<Option<Delivery>> {
        self.delivery.subscribe()
    }

    pub fn first_delivery(&self) -> Option<&Delivery> {
        self.first_delivery.get()
    }

    /// What the start waits for. A refusal gives way to the next answer, and any
    /// other answer stays.
    pub fn start(&self) -> watch::Receiver<Option<Delivery>> {
        self.start.subscribe()
    }

    /// Whether an answer has come that Connected Devices can start with.
    pub fn may_start(&self) -> bool {
        self.start
            .borrow()
            .as_ref()
            .is_some_and(|answer| answer.failure().is_none())
    }

    fn report_delivery(&self, delivery: Delivery) {
        self.first_delivery.get_or_init(|| delivery.clone());
        // A watch receiver may skip intermediate updates. Usable settings can be
        // followed at once by a failure to confirm them to the service, and that
        // mustn't hide from the start that it can go on.
        self.start.send_if_modified(|start| {
            let decided = start
                .as_ref()
                .is_some_and(|earlier| !matches!(earlier, Delivery::Failed(_)));
            if !decided {
                *start = Some(delivery.clone());
            }
            !decided
        });
        self.delivery.send_replace(Some(delivery));
    }

    pub fn daemon_state(&self, state: ConfigState) {
        let delivery = match state {
            ConfigState::Unstamped(_) => Delivery::Unstamped,
            ConfigState::Active(_) => Delivery::Active,
            ConfigState::Pending(_) => Delivery::Pending,
            ConfigState::ConfigGated {
                view: ConfigAvailability::NoApprovedConfig,
                ..
            } => Delivery::Gated,
            ConfigState::ConfigGated { refusal, .. }
            | ConfigState::NotDeliveryTarget { refusal, .. }
            | ConfigState::AnchorPending { refusal, .. } => Delivery::Failed(SettingsFailure {
                code: refusal.code,
                message: refusal.message,
            }),
            ConfigState::Failed { reasons, .. } => Delivery::Failed(SettingsFailure {
                code: "apply_failed".into(),
                message: reasons.join("; "),
            }),
            _ => Delivery::Failed(SettingsFailure {
                code: "invalid_state".into(),
                message: state.as_str().into(),
            }),
        };
        self.report_delivery(delivery);
    }

    pub fn daemon_error(&self, error: ConfigError) {
        match error {
            ConfigError::Refused(body) => self.reject(body.code, body.message),
            error => {
                let code = match error {
                    ConfigError::Protocol(_) => "config_protocol_error",
                    ConfigError::Timeout => "config_timeout",
                    ConfigError::ConnectionClosed => "connection_closed",
                    _ => "config_error",
                };
                self.report_delivery(Delivery::Unanswered(SettingsFailure {
                    code: code.into(),
                    message: error.to_string(),
                }));
            }
        }
    }

    fn reject(&self, code: impl Into<String>, message: String) {
        self.report_delivery(Delivery::Failed(SettingsFailure {
            code: code.into(),
            message,
        }));
    }

    pub async fn fallback(&self, module: &str, path: &Path) {
        match self.files(module, path).await {
            Ok(()) => {
                self.report_delivery(Delivery::Files);
            }
            Err(error) => self.reject("settings_file_invalid", error),
        }
    }

    pub fn startup_snapshot(&self) -> Settings {
        self.active.borrow().clone().unwrap_or_else(|| {
            Settings::validate(MODULE, None, self.flags).expect("valid settings defaults")
        })
    }

    pub fn access(&self) -> AccessSettings {
        self.active
            .borrow()
            .as_ref()
            .map_or_else(AccessSettings::default, |settings| settings.live.access)
    }

    pub fn apply(&self, module: &str, view: ConfigView) -> Result<(), Vec<String>> {
        if view.project_id.is_some() {
            return Err(vec![
                "Connected Devices settings are not project-scoped".into()
            ]);
        }
        self.publish(module, Some(view.effective))
            .map_err(|reason| vec![reason])
    }

    async fn files(&self, module: &str, path: &Path) -> Result<(), String> {
        let value = match tokio::fs::read(path).await {
            Ok(bytes) => Some(parse_jsonc(&bytes)?),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("could not read {}: {error}", path.display())),
        };
        self.publish(module, value)
    }

    fn publish(&self, module: &str, value: Option<Value>) -> Result<(), String> {
        let candidate = Settings::validate(module, value, self.flags)?;
        self.active.send_replace(Some(candidate));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use subc_client_rs::config::{ConfigLayer, ConfigLayerSnapshot, ConfigStatus};

    #[test]
    fn settings_declaration_uses_only_lossless_numbers() {
        // Check each number with the same encoder that config.declare uses.
        fn check(value: &Value, path: &str) {
            match value {
                Value::Number(number) => {
                    subc_config::canonical_json(value).unwrap_or_else(|error| {
                        panic!("{path}: {number} is not lossless for config.declare: {error}")
                    });
                }
                Value::Array(values) => {
                    for (index, item) in values.iter().enumerate() {
                        check(item, &format!("{path}/{index}"));
                    }
                }
                Value::Object(values) => {
                    for (key, item) in values {
                        check(
                            item,
                            &format!("{path}/{}", key.replace('~', "~0").replace('/', "~1")),
                        );
                    }
                }
                _ => {}
            }
        }
        check(&document(), "");
    }

    #[cfg(feature = "fault-hooks")]
    #[test]
    fn exact_rig_limits_do_not_extend_the_settings_schema() {
        let test_limits = serde_json::from_value(
            json!({"max_body_bytes":4096,"default_deadline_ms":3200,"ledger_dispatch_max_ms":4000}),
        )
        .unwrap();
        assert!(serde_json::from_value::<TestLimits>(json!({"unknown":1})).is_err());
        let flags = DeveloperFlags {
            test_limits,
            ..DeveloperFlags::default()
        };
        let settings = Settings::validate(MODULE, None, flags).unwrap();
        assert_eq!(settings.links.max_body_bytes, 4096);
        assert_eq!(settings.links.ledger_dispatch_max_ms(), 4000);
        assert!(Settings::validate(
            MODULE,
            Some(json!({"devices":{"max_body_bytes":4096}})),
            flags
        )
        .is_err());
    }

    #[test]
    fn settings_schema_and_defaults_follow_daemon_rules() {
        let schema = Schema::new(document()).expect("daemon accepts declaration");
        let defaults = schema
            .review_tuple(&[], &ValidationContext::new(MODULE, None))
            .unwrap();
        assert_eq!(
            defaults.effective,
            json!({
                "network":{"listen_address":"0.0.0.0:7841","announce_on_local_network":true,"router_port_mapping":true},
                "cloud":{"service_url":"wss://rdv.cortexkit.io/v1/ws","relay_url":"wss://rdv.cortexkit.io"},
                "audit":{"keep_days":30,"max_records":500000},
                "devices":{"calls_at_once":64,"live_watches":16,"max_message_mb":16,"call_time_limit_minutes":5,
                    "reconnect_grace_seconds":90,"change_records_keep_hours":24,"change_records_max":4096,"change_records_max_mb":256,"quantum_safe_link":true,
                    "confirm_sharing_on":true,"confirm_hub_change":true,"access_changes_from":"computer"},
                "remote_tools":{"enabled":true}
            })
        );
        assert!(Settings::validate(
            MODULE,
            Some(json!({"network":{"device_key_path":"key"}})),
            DeveloperFlags::default()
        )
        .is_err());
    }

    #[test]
    fn quantum_safe_connections_are_on_until_a_person_turns_them_off() {
        assert!(Settings::default().links.quantum_safe_link);
        let off = Settings::validate(
            MODULE,
            Some(json!({"devices":{"quantum_safe_link":false}})),
            DeveloperFlags::default(),
        )
        .unwrap();
        assert!(!off.links.quantum_safe_link);
        let leaf = &document()["properties"]["devices"]["properties"]["quantum_safe_link"];
        assert_eq!(leaf["x-ck-apply"], "new_sessions");
        assert_eq!(leaf["x-ck-level"], "expert");
    }

    #[test]
    fn listen_address_defaults_to_every_network_and_empty_still_dials_out_only() {
        let flags = DeveloperFlags::default();
        assert_eq!(
            Settings::default().restart.listen_addr.as_deref(),
            Some("0.0.0.0:7841")
        );
        let dial_out_only = Settings::validate(
            MODULE,
            Some(json!({"network":{"listen_address":""}})),
            flags,
        )
        .unwrap();
        assert_eq!(dial_out_only.restart.listen_addr, None);
        let set = Settings::validate(
            MODULE,
            Some(json!({"network":{"listen_address":"[::1]:9000"}})),
            flags,
        )
        .unwrap();
        assert_eq!(set.restart.listen_addr.as_deref(), Some("[::1]:9000"));
    }

    #[test]
    fn remote_tools_enabled_carries_only_the_locked_safety_mark() {
        let document = document();
        // The Locked level turns tools off; Open, Balanced and Careful leave
        // them as configured, so the mark names only Locked.
        assert_eq!(
            document["properties"]["remote_tools"]["properties"]["enabled"]["x-ck-safety"],
            json!({"locked": {"value": false, "line": "Your tools on other computers are off"}})
        );
        // Building the schema runs the validator, including the safety-mark
        // rules, over the declared document.
        Schema::new(document.clone()).expect("declared settings pass the validator");
        // No other setting carries a mark.
        fn check(value: &Value, path: &str) {
            if let Some(properties) = value.get("properties").and_then(Value::as_object) {
                for (name, child) in properties {
                    check(child, &format!("{path}/{name}"));
                }
            }
            if let Some(mark) = value.get("x-ck-safety") {
                assert_eq!(
                    path, "/remote_tools/enabled",
                    "only /remote_tools/enabled carries a safety mark"
                );
                // A computer on which nobody chose a level uses the values of Balanced.
                assert!(mark
                    .get("balanced")
                    .is_none_or(|balanced| balanced["value"] == value["default"]));
            }
        }
        check(&document, "");
    }

    #[test]
    fn every_setting_says_whether_a_change_of_it_is_guarded() {
        let declared = Schema::new(document()).unwrap();
        assert_eq!(
            declared.settings_without_classification(),
            Vec::<String>::new()
        );
        let document = document();
        let mut unguarded = Vec::new();
        for (group, node) in document["properties"].as_object().unwrap() {
            for (key, leaf) in node["properties"].as_object().unwrap() {
                if leaf["x-ck-guards"] == false {
                    unguarded.push(format!("/{group}/{key}"));
                }
            }
        }
        assert_eq!(
            unguarded,
            [
                "/devices/call_time_limit_minutes",
                "/devices/calls_at_once",
                "/devices/change_records_keep_hours",
                "/devices/change_records_max",
                "/devices/change_records_max_mb",
                "/devices/live_watches",
                "/devices/max_message_mb",
                "/devices/reconnect_grace_seconds",
            ],
            "only limits and record keeping that no device gains anything from"
        );
    }

    #[test]
    fn every_setting_declares_its_settings_level() {
        // Apps show an untagged setting only under Advanced, so every leaf
        // names its level, and groups stay untagged so each leaf decides.
        let declared = document();
        let mut levels = std::collections::BTreeMap::new();
        for (group, node) in declared["properties"].as_object().unwrap() {
            assert!(node.get("x-ck-level").is_none(), "group {group} is tagged");
            for (key, leaf) in node["properties"].as_object().unwrap() {
                let level = leaf["x-ck-level"]
                    .as_str()
                    .unwrap_or_else(|| panic!("/{group}/{key} has no level"));
                levels.insert(format!("/{group}/{key}"), level.to_owned());
            }
        }
        let named = |level: &str| {
            levels
                .iter()
                .filter(|(_, l)| l.as_str() == level)
                .map(|(path, _)| path.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            named("simple"),
            [
                "/devices/access_changes_from",
                "/devices/confirm_sharing_on",
                "/network/announce_on_local_network",
                "/remote_tools/enabled",
            ]
        );
        assert_eq!(
            named("advanced"),
            [
                "/audit/keep_days",
                "/devices/call_time_limit_minutes",
                "/devices/confirm_hub_change",
                "/network/listen_address",
                "/network/router_port_mapping",
            ]
        );
        assert_eq!(named("expert").len(), 11);
        assert_eq!(levels.len(), 20);
        Schema::new(declared).expect("daemon accepts the level annotations");
    }

    #[test]
    fn service_addresses_and_technical_limits_are_hidden_but_still_count() {
        let document = document();
        let mut hidden = Vec::new();
        for (group, node) in document["properties"].as_object().unwrap() {
            assert!(node.get("x-ck-hidden").is_none());
            for (key, leaf) in node["properties"].as_object().unwrap() {
                if leaf["x-ck-hidden"] == true {
                    hidden.push(format!("/{group}/{key}"));
                }
            }
        }
        assert_eq!(
            hidden,
            [
                "/audit/max_records",
                "/cloud/relay_url",
                "/cloud/service_url",
                "/devices/call_time_limit_minutes",
                "/devices/calls_at_once",
                "/devices/change_records_keep_hours",
                "/devices/change_records_max",
                "/devices/change_records_max_mb",
                "/devices/live_watches",
                "/devices/max_message_mb",
                "/devices/reconnect_grace_seconds",
            ]
        );
        let set = Settings::validate(
            MODULE,
            Some(json!({"devices":{"max_message_mb":32}})),
            DeveloperFlags::default(),
        )
        .unwrap();
        assert_eq!(set.links.max_body_bytes as u64, 32 * MB);
    }

    #[test]
    fn remote_tools_setting_is_live_and_can_only_be_restricted() {
        let declaration = document();
        let group = &declaration["properties"]["remote_tools"];
        let enabled = &group["properties"]["enabled"];
        assert_eq!(group["title"], "Remote tools");
        assert_eq!(enabled["default"], true);
        assert_eq!(enabled["x-ck-bound"], "lower_only");
        assert_eq!(enabled["x-ck-ordering"], json!([false, true]));
        assert_eq!(enabled["x-ck-apply"], "live");
    }

    #[test]
    fn settings_reference_headings_match_schema_leaves() {
        let docs = include_str!("../../../docs/module/callosum.md");
        let coverage = subc_config::settings_coverage(&document(), docs).unwrap();
        assert_eq!(
            coverage,
            subc_config::SettingsCoverage {
                section_found: true,
                missing: vec![],
                unknown: vec![],
                duplicate: vec![],
            }
        );
    }

    fn view(effective: Value) -> ConfigView {
        ConfigView::new(
            1,
            effective,
            Default::default(),
            vec![],
            ConfigStatus::Active,
        )
    }

    #[test]
    fn settings_access_preferences_apply_to_existing_readers() {
        let active = ActiveSettings::new(DeveloperFlags::default());
        let reader = active.subscribe();
        assert_eq!(active.access(), AccessSettings::default());
        active
            .apply(
                MODULE,
                view(json!({
                    "devices": {
                        "confirm_sharing_on": false,
                        "confirm_hub_change": false,
                        "access_changes_from": "app_only"
                    },
                    "remote_tools": {"enabled": false}
                })),
            )
            .unwrap();
        let access = reader.borrow().as_ref().unwrap().live.access;
        assert_eq!(access, active.access());
        assert!(!access.confirm_sharing_on);
        assert!(!access.confirm_hub_change);
        assert!(!access.remote_tools_enabled);
        assert!(!access.access_changes_from.allows_widening(false));
        assert!(access.access_changes_from.allows_widening(true));
        assert!(active
            .apply(
                MODULE,
                view(json!({"devices":{"access_changes_from":"cli"}}))
            )
            .is_err());
        assert_eq!(active.access(), access);
        active.apply(MODULE, view(json!({}))).unwrap();
        assert_eq!(active.access(), AccessSettings::default());
        assert!(active.access().access_changes_from.allows_widening(false));
    }

    #[test]
    fn settings_integral_decimals_are_accepted_and_fractions_name_the_setting() {
        let flags = DeveloperFlags::default();
        let request = |body: &[u8]| {
            ConfigReviewRequest::new(
                1,
                vec![ConfigLayerSnapshot::file(
                    MODULE,
                    ConfigLayer::User,
                    "/settings/callosum.jsonc",
                    Some(body.to_vec()),
                )],
                None,
            )
        };
        let integral = br#"{"devices":{"calls_at_once":64.0}}"#;
        let reply = review(MODULE, &request(integral), flags);
        assert!(reply.refusals.is_empty());
        let active = ActiveSettings::new(flags);
        active
            .apply(MODULE, view(parse_jsonc(integral).unwrap()))
            .unwrap();
        assert_eq!(active.startup_snapshot().links.max_in_flight, 64);

        let fraction = request(br#"{"devices":{"calls_at_once":64.5}}"#);
        let reply = review(MODULE, &fraction, flags);
        assert_eq!(reply.refusals.len(), 1);
        let refusal = serde_json::to_string(&reply.refusals[0]).unwrap();
        assert!(refusal.contains("value_invalid"), "{refusal}");
        assert!(refusal.contains("/devices/calls_at_once"), "{refusal}");
    }

    #[test]
    fn settings_review_accepts_only_an_ip_address_with_a_port_to_listen_on() {
        let review = |address: &str| {
            let body = json!({"network":{"listen_address":address}}).to_string();
            let request = ConfigReviewRequest::new(
                1,
                vec![ConfigLayerSnapshot::file(
                    MODULE,
                    ConfigLayer::User,
                    "/settings/callosum.jsonc",
                    Some(body.into_bytes()),
                )],
                None,
            );
            super::review(MODULE, &request, DeveloperFlags::default())
        };
        let refused = review("localhost:7841");
        assert_eq!(refused.refusals.len(), 1);
        let reply = serde_json::to_string(&refused.refusals[0]).unwrap();
        assert!(reply.contains("IP address with a port"), "{reply}");
        for address in ["", "127.0.0.1:7841", "[::1]:7841"] {
            assert!(review(address).refusals.is_empty(), "{address}");
        }
    }

    /// A change in the settings folder waits for the person's approval, so a
    /// program that wrote there by itself would ask about something nobody
    /// did. Only `user_file` may look the folder up, its path may only go to
    /// the declaration and the read fallback, and this file writes nothing.
    #[test]
    fn production_code_never_writes_below_the_settings_folder() {
        const WRITES: &[&str] = &[
            "OpenOptions",
            "AtomicFile",
            "File::create",
            "fs::write",
            "write_all",
            "hard_link",
            "rename(",
            "copy(",
            "create_dir",
            "symlink",
        ];
        fn scan(dir: &Path, found: &mut Vec<(String, String)>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    scan(&path, found);
                    continue;
                }
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                if !name.ends_with(".rs") || name.contains("test") {
                    continue;
                }
                let source = std::fs::read_to_string(&path).unwrap();
                let code =
                    crate::source_scan::code(&crate::source_scan_context::production_text(&source));
                let statements = code
                    .lines()
                    .map(str::trim)
                    .filter(|line| line.contains("user_file") || line.contains("config_home"));
                found.extend(statements.map(|line| (name.clone(), line.to_owned())));
            }
        }
        let mut found = Vec::new();
        for sources in crate::source_scan_context::program_source_dirs() {
            scan(&sources, &mut found);
        }
        found.sort();
        let uses = |file: &str| {
            found
                .iter()
                .filter(|(name, _)| name == file)
                .map(|(_, line)| line.as_str())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            uses("main.rs"),
            [
                ".fallback(&settings.module_id, &settings.user_file)",
                "Some(fed_module::settings::declaration(&settings.user_file))",
                "user_file: PathBuf,",
                "user_file: fed_module::settings::user_file()?,",
            ]
        );
        assert_eq!(
            uses("settings.rs"),
            [
                "let home = PathBuf::from(cortexkit_store_types::resolve_config_home());",
                "pub fn user_file() -> Result<PathBuf, String> {",
            ]
        );
        assert_eq!(found.len(), 6, "no other file may use the path: {found:?}");

        let settings = crate::source_scan::code(&crate::source_scan_context::production_text(
            include_str!("settings.rs"),
        ));
        for write in WRITES {
            assert!(
                !settings.contains(write),
                "settings.rs must not use {write}"
            );
        }
    }

    #[test]
    fn settings_review_and_apply_refuse_candidate_without_replacing_active_view() {
        let active = ActiveSettings::new(DeveloperFlags::default());
        active
            .apply(
                MODULE,
                view(json!({"network":{"router_port_mapping":false}})),
            )
            .unwrap();
        let request = ConfigReviewRequest::new(1, vec![ConfigLayerSnapshot::file(
            MODULE, ConfigLayer::User, "/not/a/readable/callosum.jsonc",
            Some(br#"{"cloud":{"service_url":"ws://example.test/"},"network":{"router_port_mapping":true}}"#.to_vec()),
        )], None);
        assert!(!review(MODULE, &request, DeveloperFlags::default())
            .refusals
            .is_empty());
        assert!(active.apply(MODULE, view(json!({"cloud":{"service_url":"ws://example.test/"},"network":{"router_port_mapping":true}}))).is_err());
        assert!(!active.startup_snapshot().live.wan_port_mapping);
        assert_eq!(active.startup_snapshot().restart.control_url, SERVICE_URL);
    }

    #[test]
    fn settings_gated_without_view_uses_defaults_not_the_user_file() {
        let active = ActiveSettings::new(DeveloperFlags::default());
        active.daemon_state(ConfigState::ConfigGated {
            view: ConfigAvailability::NoApprovedConfig,
            refusal: subc_protocol::ErrorBody::new("config_gated", "no approval"),
        });
        assert_eq!(*active.delivery().borrow(), Some(Delivery::Gated));
        assert!(active.subscribe().borrow().is_none());
        assert_eq!(active.startup_snapshot(), Settings::default());
    }
}

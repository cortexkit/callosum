use super::{
    device_configuration::{StoredPolicyReport, StoredPolicyStatus},
    *,
};
use crate::remote_pair_runtime::OwnAppReport;
use fed_core::causes::{self, Cause, Causes, MAX_CAUSES};
use std::borrow::Cow;
use subc_protocol::session::HealthStatus;

type SessionContact = (
    Option<u64>,
    Arc<AtomicU64>,
    Option<fed_core::frame::LetsYouAdd>,
    Option<Arc<OwnAppReport>>,
);

#[derive(PartialEq, Eq)]
pub(super) enum IdentityBoot {
    Waiting,
    Unavailable,
    UpgradeRequired,
    Missing,
    OfAnotherComputer,
    PutAside(String),
}

impl IdentityBoot {
    fn code(&self) -> &'static str {
        match self {
            Self::Waiting | Self::Unavailable => "identity_unavailable",
            Self::UpgradeRequired => "vault_upgrade_required",
            Self::Missing => "identity_missing",
            Self::OfAnotherComputer | Self::PutAside(_) => "identity_of_another_computer",
        }
    }

    /// What the person has to do before Connected Devices can start. `None` while waiting may
    /// be enough. Nothing else that health could say matters until then.
    fn needs_the_person(&self) -> Option<HealthReason> {
        match self {
            Self::Waiting | Self::Unavailable => None,
            Self::UpgradeRequired => Some(HealthReason::new(
                "Update the Credential Vault: Connected Devices needs a newer version to start",
                causes::vault_too_old(),
            )),
            Self::Missing => Some(HealthReason::new(
                "This computer's identity isn't in the Credential Vault any more, so no device can connect. Put the vault's data from before back. If you don't have it, run ck callosum start-anew.",
                causes::identity_missing(),
            )),
            Self::OfAnotherComputer => Some(HealthReason::new(
                "The Credential Vault holds another computer's identity, so no device can connect. Put this computer's own vault data back. If you don't have it, run ck callosum start-anew.",
                causes::identity_of_another_computer(),
            )),
            Self::PutAside(name) => Some(HealthReason::new(
                format!("This computer's own identity was put aside in the Credential Vault, so no device can connect. Run ck auth module-secret put-back --module callosum --name {name}, then ck module restart callosum."),
                causes::identity_put_aside(name),
            )),
        }
    }
}

impl Default for HealthState {
    fn default() -> Self {
        Self {
            peers: std::sync::Mutex::new(HashMap::new()),
            audit_chain_broken: std::sync::Mutex::new(None),
            audit_break_evidence: std::sync::Mutex::new(None),
            audit_unacknowledged_breaks: std::sync::atomic::AtomicU64::new(0),
            audit_oldest_retained_ms: std::sync::Mutex::new(None),
            audit_store: std::sync::OnceLock::new(),
            stored_policy: StdMutex::default(),
            rendezvous: std::sync::Mutex::new(RendezvousHealth::Disabled),
            account_unreachable_since: StdMutex::default(),
            renewal_health: std::sync::OnceLock::new(),
            rendezvous_credential_error: AtomicBool::new(false),
            sign_in_again: AtomicBool::new(false),
            shared_identity: shared_identity::SharedIdentity::new(sleep_clock()),
            saved_request_unreadable: AtomicBool::new(false),
            identity_error: std::sync::Mutex::new(None),
            candidate_publication: std::sync::Mutex::new(CandidatePublicationHealth::Healthy),
            listen_failure: std::sync::Mutex::new(None),
            spare_port: std::sync::Mutex::new(None),
            records_unread_since: std::sync::Mutex::new(None),
            removal_unread: AtomicBool::new(false),
            bus_publish: StdMutex::default(),
            wan_port_mapping: std::sync::Mutex::new((
                crate::wan_mapping::MappingState::Unsupported,
                None,
            )),
            local_network_refused: AtomicBool::new(false),
            app_name: std::sync::OnceLock::new(),
            catalog_modules: std::sync::Mutex::new(HashMap::new()),
            last_successful_poll_ms: AtomicU64::new(0),
            unverified_offers_dropped: AtomicU64::new(0),
            inbound_source_limits: std::sync::Mutex::new(None),
            own_key_record: std::sync::RwLock::new(Arc::new(NoOwnKeyRecord)),
            identity_alerts: std::sync::Mutex::new(IdentityAlerts::default()),
            serving_drain: crate::forwarder::ServingDrain::new(),
            serving_subscriptions: crate::subscription::SubscriptionLimits::new(),
            release_builds: std::sync::Mutex::new(HashMap::new()),
            own_record_sessions: Arc::default(),
            hub_sessions: Default::default(),
            hub_move_notification_failures: Default::default(),
            hub_leave_retries: Default::default(),
            hub_bus_readiness: Default::default(),
            remote_providers: tokio::sync::watch::Sender::new(0),
            #[cfg(test)]
            sender_catalog_suppression_log_events: AtomicU64::new(0),
            #[cfg(test)]
            before_policy_snapshot: StdMutex::new(None),
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct AccountOutage {
    wall_ms: u64,
    last_look: tokio::time::Instant,
    observed: Duration,
}

impl AccountOutage {
    fn start() -> Self {
        Self {
            wall_ms: fed_core::time::now_ms(),
            last_look: tokio::time::Instant::now(),
            observed: Duration::ZERO,
        }
    }

    fn looked(&mut self, now: tokio::time::Instant) {
        // A long gap between looks may be sleep, not time spent trying to connect.
        self.observed += now
            .saturating_duration_since(self.last_look)
            .min(Duration::from_secs(120));
        self.last_look = now;
    }
}

/// The device was removed from the account.
pub(super) const TUNNEL_TOMBSTONED: &str = "closed:tombstoned";
/// The device came from a trust backup that nothing has confirmed yet, so this
/// computer refuses it.
pub(super) const TUNNEL_RESTORE_UNCONFIRMED: &str = "closed:restore_unconfirmed";
/// The device didn't come back within the grace time after its session.
pub(super) const TUNNEL_GRACE_ELAPSED: &str = "closed:dormant_grace_elapsed";

/// What one device's connection state means for this computer's health.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Standing {
    /// Connected, or within the grace time after a session.
    Connected,
    /// Not connected, and nothing is wrong: a phone sleeps, an app is closed,
    /// a computer is switched off.
    Absent,
    /// Removed from the account, so it isn't a paired device any more.
    Removed,
    /// This computer refuses the device, however reachable it is.
    Unavailable,
}

/// Whether the end of a session is a fault, rather than one of the ordinary
/// ways a device goes away. A fault means one side broke the protocol or sent
/// something the other can't accept, so waiting alone doesn't repair it.
///
/// Every reason is listed, so a new one doesn't compile until it is decided.
pub(super) fn session_end_is_fault(reason: &CloseReason) -> bool {
    match reason {
        CloseReason::Violation { what: _ } => true,
        CloseReason::PeerBye { code } => bye_names_fault(code),
        // This side sends the removal code when the device was removed from
        // the account. A removed device isn't a paired one that failed.
        CloseReason::LocalBye { code } | CloseReason::LocalClose { code } => {
            code != RECIPIENT_TOMBSTONED_BYE && bye_names_fault(code)
        }
        // A sleeping phone, a closed app and a lost network all end a session
        // in one of these ways. An overload is this computer falling behind;
        // the next connection starts with an empty queue.
        CloseReason::Stale
        | CloseReason::LocalOverload { queue: _ }
        | CloseReason::TransportClosed { code: _ }
        | CloseReason::Transport { what: _ } => false,
    }
}

/// Whether a goodbye code says that the two sides can't work together: a broken
/// protocol, versions or limits that don't fit, or a refused membership. Any
/// other goodbye is an ordinary end, such as a shutdown, a rotation or a
/// duplicate session, and so is a code this version doesn't know.
fn bye_names_fault(code: &str) -> bool {
    matches!(
        code,
        "fed_protocol_violation"
            | "fed_version_unsupported"
            | "fed_limits_unsupported"
            | "fed_feature_downgrade"
            | INCOMPATIBLE_DAEMON_BYE
            | FED_SUSPENDED_BYE
            | SENDER_MEMBERSHIP_FENCED_BYE
            | RECIPIENT_TOMBSTONED_BYE
    )
}

/// The tunnel label of an ended session.
fn session_end_label(reason: &CloseReason) -> String {
    format!("closed:{reason:?}")
}

/// While a computer's mutation gate is closed, this computer sends it no changes.
/// This says whether the gate is closed only because no session is ready yet: there is
/// none, one is being set up, or the device isn't on the account's list. Any other
/// reason keeps the gate closed however good the connection is.
fn gate_waits_for_connection(reason: &str) -> bool {
    matches!(
        reason,
        "peer session closed"
            | "no active session"
            | "peer entered dormant state"
            | "session recovery has not completed"
            | SNAPSHOT_ABSENT_BYE
    )
}

impl TunnelState {
    fn from_label(label: String) -> Self {
        match label.as_str() {
            "dialing" => Self::Dialing,
            "awaiting_dial" => Self::AwaitingDial,
            "established" => Self::Established,
            "dormant" => Self::Dormant,
            "away" => Self::Away,
            "unpaired" => Self::Unpaired,
            "fed_suspended" => Self::FedSuspended,
            value if value.starts_with("closed:") => Self::Closed(label),
            _ => Self::Other(label),
        }
    }

    pub(super) fn as_label(&self) -> &str {
        match self {
            Self::Dialing => "dialing",
            Self::AwaitingDial => "awaiting_dial",
            Self::Established => "established",
            Self::Dormant => "dormant",
            Self::Away => "away",
            Self::Unpaired => "unpaired",
            Self::FedSuspended => "fed_suspended",
            Self::Closed(label) => label,
            Self::Other(label) => label,
        }
    }

    /// Whether entering this state drops a remembered fault: a good session
    /// proves the connection works, and a device that is no longer paired has
    /// no connection to repair.
    fn forgets_faults(&self) -> bool {
        matches!(self, Self::Established | Self::Unpaired) || self.standing() == Standing::Removed
    }

    fn standing(&self) -> Standing {
        match self {
            Self::Established | Self::Dormant => Standing::Connected,
            Self::Dialing | Self::AwaitingDial | Self::Away | Self::Unpaired => Standing::Absent,
            Self::FedSuspended | Self::Other(_) => Standing::Unavailable,
            Self::Closed(label) => match label.as_str() {
                TUNNEL_TOMBSTONED => Standing::Removed,
                TUNNEL_RESTORE_UNCONFIRMED => Standing::Unavailable,
                // An ended session, or a grace time that is over. Whether the
                // end was a fault is kept in `transport_fault`.
                _ => Standing::Absent,
            },
        }
    }
}

impl serde::Serialize for TunnelState {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_label())
    }
}

pub(super) fn serialize_last_seen<S: serde::Serializer>(
    timestamp: &Arc<AtomicU64>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serde::Serialize::serialize(&last_seen(timestamp), serializer)
}

/// Zero stands for a device that was never heard from.
fn last_seen(timestamp: &AtomicU64) -> Option<u64> {
    let value = timestamp.load(Ordering::Relaxed);
    (value != 0).then_some(value)
}

impl PeerHealthEntry {
    /// A device that nothing is known about yet.
    fn awaiting_dial(name: &str) -> Self {
        Self {
            computer: false,
            transport_fault: None,
            unpaired_there: false,
            away_since_ms: None,
            name: name.to_owned(),
            registry_renamed: false,
            gate_closed_reason: Some(TunnelState::AwaitingDial.as_label().to_owned()),
            gate_closed: true,
            poisoned_ledger_epoch: None,
            catalog_refusal_reason: None,
            ledger_capacity: None,
            subscriptions_live: 0,
            subscription_ends_lagged: 0,
            subscription_ends_module_restarted: 0,
            catalog_sender_suppressed: false,
            authority_gate: None,
            tunnel: TunnelState::AwaitingDial,
            carrier: None,
            quantum_safe: None,
            since_unix_ms: unix_now_ms(),
            last_seen_unix_ms: Arc::new(AtomicU64::new(0)),
            pairing_counter: None,
            lets_us_add: None,
            our_app: None,
            deadline_unix_ms: None,
        }
    }

    pub(super) fn last_seen_ms(&self) -> Option<u64> {
        last_seen(&self.last_seen_unix_ms)
    }
}

/// How long device-removal bus publishes must keep failing before health
/// goes Degraded. The window rides out a bus restart without flapping, and
/// the first success after it clears the failure run at once.
const BUS_UNREACHABLE_AFTER: Duration = Duration::from_secs(60);

impl BusPublishHealth {
    fn unreachable_duration(self) -> Option<Duration> {
        match self {
            Self::FailingSince(started) => {
                let elapsed = started.elapsed();
                (elapsed >= BUS_UNREACHABLE_AFTER).then_some(elapsed)
            }
            Self::NoFailure | Self::NotSetUp => None,
        }
    }
}

#[derive(Default)]
pub(super) struct HealthIssues {
    identity_blocker: Option<HealthReason>,
    failing: Option<HealthReason>,
    degraded: [Option<HealthReason>; 16],
    sign_in_again: Option<HealthReason>,
    /// What the person should know although everything works, or although only they
    /// can go on. It leaves the status alone, because `ck upgrade` judges an update by
    /// the status: it takes the update back if a module that was `ok` before stays
    /// `degraded` after it. A sentence that an older version didn't have would
    /// otherwise undo every update that brings it.
    notes: [Option<HealthReason>; 9],
    fallback_note: Option<HealthReason>,
}

#[derive(Clone, Debug, PartialEq)]
struct HealthReason {
    sentence: Cow<'static, str>,
    cause: Option<Cause>,
}

impl HealthReason {
    fn new(sentence: impl Into<Cow<'static, str>>, cause: Cause) -> Self {
        Self {
            sentence: sentence.into(),
            cause: Some(cause),
        }
    }

    fn sentence_only(sentence: impl Into<Cow<'static, str>>) -> Self {
        Self {
            sentence: sentence.into(),
            cause: None,
        }
    }
}

/// The health reason while audit rows go unrecorded. One plain line, well
/// within the summary limit even beside the longest other reason.
pub(super) const AUDIT_ROWS_UNRECORDED: &str =
    "device activity history isn't being recorded; see the Connected Devices log";

/// The health reason when the check itself failed, so nobody knows how things are.
const CHECK_FAILED: &str =
    "Connected Devices couldn't check its own health; see the Connected Devices log";

/// The health note when only one half of the sign-in is left, the credential or
/// the account in the store, or the two are of different accounts. That is so after
/// an older copy of the store was put back, or trust was imported from a backup. For everything
/// else this computer is signed out then, which is a normal state.
pub(super) const SIGN_IN_AGAIN: &str =
    "this computer has to sign in to your CortexKit account again; run ck account login --pair";

/// The health note after the person chose this computer again, until the account knows it.
pub(super) const COPY_NOT_TOLD: &str =
    "one step is left before this computer works again: run ck account login --pair; until then \
     your other computer goes on and no device can connect here";

/// The health reason while another computer uses this computer's key.
const IDENTITY_IN_USE_ELSEWHERE: &str =
    "another computer uses this computer's CortexKit identity, for example because its home \
     folder was copied to a new computer; stop CortexKit on one of the two";

/// The health note when the start couldn't read which devices were unpaired
/// here. Nothing can have come back, but a later start would need the record.
pub(super) const RETIREMENTS_UNREADABLE: &str =
    "the record of the devices you unpaired can't be read; run ck doctor";

/// A health reason, when an older copy of the store was put back, too. Its devices could
/// have been unpaired since, so they are refused. Another computer still lists
/// this one as paired and opens no window for it until it's unpaired there.
pub(super) const DEVICES_WAIT_FOR_RETIREMENTS: &str =
    "an older device list was put back and the record of unpaired devices can't be read, so \
     devices stay blocked; run ck doctor or pair again; another computer has to unpair \
     this one first";

/// The health note when the start unpaired devices again, because the store
/// that was put back is from before their unpairing. `None` without such a device.
/// The person can copy this line into a public report, so only the log names them.
pub(super) fn unpaired_again_note(devices: usize) -> Option<String> {
    match devices {
        0 => None,
        1 => Some(
            "a device that was unpaired here is unpaired again, after an older copy of the device \
             list was put back; the Connected Devices log names it, pair it again if you want it"
                .into(),
        ),
        count => Some(format!(
            "{count} devices that were unpaired here are unpaired again, after an older copy of \
             the device list was put back; the Connected Devices log names them"
        )),
    }
}

/// The health note while other computers refuse this one because it was unpaired there. Causes name
/// the first of them; the line itself names none, because people copy it into public reports.
fn unpaired_there_note(computers: usize) -> String {
    match computers {
        1 => "a paired computer no longer accepts this one; pair them again".into(),
        count => format!("{count} paired computers no longer accept this one; pair them again"),
    }
}

/// The health note when the configured port was taken and the program took a spare one.
fn spare_port_note(taken: u16, used: u16) -> String {
    format!("port {taken} is taken on this computer, so Connected Devices listens on port {used}")
}

/// The health note while nobody could read for long what the other computers changed.
fn records_unread_note(since_ms: u64) -> String {
    format!(
        "permission changes from your other computers can't be read since {}",
        fed_core::time::card_time_utc(&since_ms.to_string())
    )
}

fn with_device(cause: causes::Cause, device: Option<causes::Value>) -> causes::Cause {
    match device {
        Some(device) => cause.with_value("device", device),
        None => cause,
    }
}

/// The health note for a removal that a computer with a newer version made. Shared
/// permissions count here only as far as their receivers can do without it.
const REMOVAL_UNREAD: &str =
    "a permission was taken away in a form this version can't read; update CortexKit on this \
     computer";

/// The listen address that could not be opened, kept for health.
pub(super) struct ListenFailure {
    address: String,
    error: String,
    reason: HealthReason,
}

/// The health reason when the listen address cannot be opened: one plain
/// line naming the address, the cause in plain words, and what happens
/// instead. The daemon drops a summary with brackets, so an IPv6 address is
/// written as "address port N", and the line never exceeds the summary limit
/// (an unfamiliar OS error is shortened to fit).
pub(super) fn listen_failure_reason(address: &str, error: &std::io::Error) -> String {
    let address = match address.parse::<std::net::SocketAddr>() {
        Ok(std::net::SocketAddr::V6(socket)) => format!("{} port {}", socket.ip(), socket.port()),
        Ok(socket) => socket.to_string(),
        Err(_) => address.replace(['[', ']'], ""),
    };
    let (cause, until) = match error.kind() {
        std::io::ErrorKind::AddrInUse => {
            (Cow::Borrowed("the address is in use"), "the port is free")
        }
        std::io::ErrorKind::PermissionDenied => (
            Cow::Borrowed("this computer doesn't allow it"),
            "the address is changed",
        ),
        std::io::ErrorKind::AddrNotAvailable => (
            Cow::Borrowed("that address isn't on this computer"),
            "the address is changed",
        ),
        _ => (Cow::Owned(error.to_string()), "the address is changed"),
    };
    let before = format!("can't accept direct connections on {address}: ");
    let after = format!(
        ", so devices connect through the relay until {until} and Connected Devices restarts"
    );
    let budget = subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS
        .saturating_sub(before.chars().count() + after.chars().count());
    // OS error text can hold line breaks or brackets the daemon refuses.
    let cause = cause
        .chars()
        .map(|ch| {
            if ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}' | '{' | '[' | '`') {
                ' '
            } else {
                ch
            }
        })
        .collect::<String>();
    let cause = cause.split_whitespace().collect::<Vec<_>>().join(" ");
    let cause = if cause.chars().count() > budget {
        let kept = cause
            .chars()
            .take(budget.saturating_sub(1))
            .collect::<String>();
        format!("{}…", kept.trim_end())
    } else {
        cause
    };
    format!("{before}{cause}{after}")
}

impl HealthIssues {
    #[cfg(test)]
    pub(super) fn degraded_reasons(&self) -> impl Iterator<Item = &str> {
        self.degraded
            .iter()
            .flatten()
            .map(|reason| reason.sentence.as_ref())
    }

    fn is_degraded(&self) -> bool {
        self.failing.is_some() || self.degraded.iter().any(Option::is_some)
    }

    fn waiting_for_identity(identity_ready: bool) -> Option<HealthReason> {
        (!identity_ready).then(|| {
            HealthReason::new(
                "waiting for the vault to load this computer's identity",
                causes::identity_waiting(),
            )
        })
    }

    fn reasons<'a>(
        &'a self,
        identity_waiting: Option<&'a HealthReason>,
    ) -> impl Iterator<Item = &'a HealthReason> {
        self.failing
            .iter()
            .chain(identity_waiting)
            .chain(self.degraded.iter().flatten())
    }

    /// Lead with the sign-in fix: restoring the sign-in may clear the reasons
    /// that follow it. Other notes come after the reasons if space permits.
    fn summary(&self, identity_ready: bool) -> Option<String> {
        if let Some(reason) = &self.identity_blocker {
            return Some(reason.sentence.to_string());
        }
        let waiting = Self::waiting_for_identity(identity_ready);
        let parts = self
            .sign_in_again
            .iter()
            .chain(self.reasons(waiting.as_ref()).take(2))
            .chain(self.notes.iter().flatten())
            .map(|reason| &reason.sentence);
        let mut line = String::new();
        let mut remaining = subc_protocol::session::HEALTH_SUMMARY_MAX_CHARS;
        for part in parts {
            let separator = if line.is_empty() { 0 } else { "; ".len() };
            let len = separator + part.chars().count();
            if len > remaining {
                continue;
            }
            if separator != 0 {
                line.push_str("; ");
            }
            line.push_str(part);
            remaining -= len;
        }
        if let Some(first_letter) = line.get_mut(..1) {
            first_letter.make_ascii_uppercase();
        }
        (!line.is_empty()).then_some(line).or_else(|| {
            self.fallback_note
                .as_ref()
                .map(|note| note.sentence.to_string())
        })
    }

    /// Uses the summary's order without dropping causes just to fit the
    /// English summary's character budget.
    fn causes(&self, identity_ready: bool) -> Option<Causes> {
        let waiting = Self::waiting_for_identity(identity_ready || self.identity_blocker.is_some());
        let causes = self
            .identity_blocker
            .iter()
            .chain(self.sign_in_again.iter())
            .chain(self.reasons(waiting.as_ref()))
            .chain(self.notes.iter().flatten())
            .chain(self.fallback_note.iter())
            .filter_map(|reason| reason.cause.as_ref())
            .filter(|cause| cause.check().is_ok())
            .take(MAX_CAUSES)
            .cloned()
            .collect();
        Causes::new(causes).ok()
    }
}

impl HealthState {
    /// Watch `store`'s audit commits: health degrades while audit rows go
    /// unrecorded (see [`FedStore::audit_rows_unrecorded`]). The first store
    /// attached is the one watched.
    pub fn attach_audit_store(&self, store: &Arc<FedStore>) {
        let _ = self.audit_store.set(Arc::downgrade(store));
    }

    fn audit_store(&self) -> Option<Arc<FedStore>> {
        self.audit_store.get().and_then(std::sync::Weak::upgrade)
    }

    pub(super) fn rename_peer(&self, peer: PublicKey, name: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer) {
            entry.name = name.to_owned();
            entry.registry_renamed = true;
        }
    }

    pub(super) fn set_away_for_peer(&self, peer: PublicKey, name: &str) {
        self.set_for_peer(peer, name, "away");
    }

    /// Since when a computer is away. The first call after it was reachable
    /// fixes the time, so that health, the stored catalog and the answer to a
    /// refused call all name the same one.
    pub(super) fn away_since_for_peer(&self, peer: PublicKey) -> u64 {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get_mut(&peer)
            .map_or_else(unix_now_ms, |entry| {
                *entry.away_since_ms.get_or_insert_with(unix_now_ms)
            })
    }

    /// Show that the device's session ended, and remember a fault.
    pub(super) fn set_session_ended_for_peer(
        &self,
        peer: PublicKey,
        name: &str,
        reason: &CloseReason,
    ) {
        self.set_for_peer(peer, name, session_end_label(reason));
        self.note_session_end_for_peer(peer, reason);
    }

    /// Remember a refusal of our pairing separately from a broken connection.
    /// A later dial cannot say that the other computer accepts us again.
    pub(super) fn note_session_end_for_peer(&self, peer: PublicKey, reason: &CloseReason) {
        if !session_end_is_fault(reason) {
            return;
        }
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer) {
            if entry.computer
                && matches!(reason, CloseReason::PeerBye { code } if code == RECIPIENT_TOMBSTONED_BYE)
                && !matches!(entry.tunnel, TunnelState::Unpaired)
                && entry.tunnel.standing() != Standing::Removed
            {
                if !std::mem::replace(&mut entry.unpaired_there, true) {
                    tracing::info!(target: "runtime", peer_id = %peer.fingerprint(), name = %entry.name,
                        "a paired computer no longer accepts this one; pair them again");
                }
                entry.transport_fault = None;
                entry.lets_us_add = None;
                entry.our_app = None;
            } else if !entry.unpaired_there && !entry.tunnel.forgets_faults() {
                entry.transport_fault = Some(session_end_label(reason));
            }
        }
    }

    pub(super) fn unpaired_there(&self, peer: PublicKey) -> bool {
        crate::lock_poison::lock(&self.peers)
            .get(&peer)
            .is_some_and(|entry| entry.unpaired_there)
    }

    pub(super) fn clear_unpaired_there(&self, peer: PublicKey) -> bool {
        crate::lock_poison::lock(&self.peers)
            .get_mut(&peer)
            .is_some_and(|entry| std::mem::take(&mut entry.unpaired_there))
    }

    pub(super) fn set_computer_for_peer(&self, peer: PublicKey, name: &str, computer: bool) {
        self.with_entry_for_peer(peer, name, |entry| {
            entry.computer = computer;
            if computer
                && matches!(
                    entry.tunnel,
                    TunnelState::Dialing | TunnelState::AwaitingDial | TunnelState::Dormant
                )
            {
                entry.tunnel = TunnelState::Away;
                entry.away_since_ms.get_or_insert_with(unix_now_ms);
            }
        });
    }

    #[cfg(test)]
    pub(super) fn last_seen_observer_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
    ) -> Arc<AtomicU64> {
        self.with_entry_for_peer(peer_key, peer_name, |entry| {
            Arc::clone(&entry.last_seen_unix_ms)
        })
    }

    pub(super) fn last_seen_for_pairing(
        &self,
        peer_key: PublicKey,
        pairing_counter: Option<u64>,
    ) -> Arc<AtomicU64> {
        self.peer_entry(peer_key)
            .filter(|entry| entry.pairing_counter == pairing_counter)
            .map_or_else(
                || Arc::new(AtomicU64::new(0)),
                |entry| entry.last_seen_unix_ms,
            )
    }

    pub(super) fn own_app_for_pairing(
        &self,
        peer_key: PublicKey,
        generation: u64,
    ) -> Arc<OwnAppReport> {
        self.peer_entry(peer_key)
            .filter(|entry| entry.pairing_counter == Some(generation))
            .and_then(|entry| entry.our_app)
            .unwrap_or_default()
    }

    /// Use the peer's entry, made first if there is none. Both happen under one
    /// lock: a device that is unpaired takes its entry away at any moment, so one
    /// that was there a moment ago may be gone.
    fn with_entry_for_peer<R>(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        use_entry: impl FnOnce(&mut PeerHealthEntry) -> R,
    ) -> R {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        use_entry(
            peers
                .entry(peer_key)
                .or_insert_with(|| PeerHealthEntry::awaiting_dial(peer_name)),
        )
    }

    #[cfg(test)]
    pub(super) fn test_peer_key_from_name(peer_name: &str) -> PublicKey {
        use std::hash::{Hash, Hasher};

        let mut bytes = [0; 32];
        for chunk in 0..4 {
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            (chunk, peer_name).hash(&mut hasher);
            bytes[chunk * 8..(chunk + 1) * 8].copy_from_slice(&hasher.finish().to_le_bytes());
        }
        PublicKey::try_from_bytes(bytes).expect("hashed test key is not small-order")
    }

    /// The process's serving drain state (see [`crate::forwarder::ServingDrain`]).
    pub fn serving_drain(&self) -> &Arc<crate::forwarder::ServingDrain> {
        &self.serving_drain
    }

    /// The process's per-peer subscription limits.
    pub(crate) fn serving_subscriptions(&self) -> &Arc<crate::subscription::SubscriptionLimits> {
        &self.serving_subscriptions
    }

    /// A paired computer's re-exported providers or away state changed.
    pub(crate) fn remote_providers_changed(&self) {
        self.remote_providers
            .send_modify(|revision| *revision = revision.wrapping_add(1));
    }

    pub(crate) fn subscribe_remote_providers(&self) -> tokio::sync::watch::Receiver<u64> {
        self.remote_providers.subscribe()
    }

    /// Make `proof` the one of the peer's current session, replacing any
    /// earlier session's. Only a weak reference is kept.
    pub(super) fn track_release_build(&self, peer_key: PublicKey, proof: &Arc<ReleaseProof>) {
        let mut flags = self
            .release_builds
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        // Drop entries whose sessions are gone, so peers that come and go do
        // not grow the map.
        flags.retain(|_, weak| weak.strong_count() > 0);
        flags.insert(peer_key, Arc::downgrade(proof));
    }

    /// What the proof of the peer's current session gives it (fed-wire
    /// §3.6.1). Nothing once that session is dropped or replaced.
    pub(super) fn proof_level(&self, peer_key: PublicKey) -> ProofLevel {
        self.release_builds
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer_key)
            .and_then(std::sync::Weak::upgrade)
            .map_or(ProofLevel::None, |proof| proof.level())
    }

    pub fn set_for_peer(&self, peer_key: PublicKey, peer_name: &str, tunnel: impl Into<String>) {
        self.set_with_deadline_for_peer(peer_key, peer_name, tunnel, None, None, None);
    }

    #[cfg(test)]
    pub fn set(&self, peer_name: &str, tunnel: impl Into<String>) {
        self.set_for_peer(Self::test_peer_key_from_name(peer_name), peer_name, tunnel);
    }

    pub(super) fn set_established_for_pairing(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        carrier: CarrierKind,
        quantum_safe: bool,
        contact: SessionContact,
    ) {
        self.set_with_deadline_for_peer(
            peer_key,
            peer_name,
            "established",
            None,
            Some((carrier.health_label(), quantum_safe)),
            Some(contact),
        );
    }

    #[cfg(test)]
    pub(super) fn set_established_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        carrier: CarrierKind,
        quantum_safe: bool,
    ) {
        let observed = self.last_seen_observer_for_peer(peer_key, peer_name);
        self.set_established_for_pairing(
            peer_key,
            peer_name,
            carrier,
            quantum_safe,
            (None, observed, None, None),
        );
    }

    /// As after a session with this peer came up on a direct connection.
    #[cfg(test)]
    pub(crate) fn set_connected_for_tests(&self, peer_key: PublicKey) {
        self.set_established_for_peer(peer_key, "peer", CarrierKind::Tcp, true);
    }

    #[cfg(test)]
    pub(crate) fn set_pairing_announcement_for_tests(
        &self,
        peer_key: PublicKey,
        generation: u64,
        classes: Option<fed_core::frame::LetsYouAdd>,
        supports_own_app: bool,
    ) -> Option<Arc<OwnAppReport>> {
        let our_app = supports_own_app.then(|| self.own_app_for_pairing(peer_key, generation));
        self.set_established_for_pairing(
            peer_key,
            "Studio computer",
            CarrierKind::Tcp,
            true,
            (
                Some(generation),
                Arc::new(AtomicU64::new(0)),
                classes,
                our_app.clone(),
            ),
        );
        our_app
    }

    #[cfg(test)]
    pub(super) fn set_established(&self, peer_name: &str, carrier: CarrierKind) {
        self.set_established_for_peer(
            Self::test_peer_key_from_name(peer_name),
            peer_name,
            carrier,
            true,
        );
    }

    pub(crate) fn set_dormant_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        deadline: Instant,
    ) {
        let remaining_ms = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let now_ms = unix_now_ms();
        self.set_with_deadline_for_peer(
            peer_key,
            peer_name,
            "dormant",
            Some(now_ms.saturating_add(remaining_ms)),
            None,
            None,
        );
    }

    #[cfg(test)]
    pub fn set_dormant(&self, peer_name: &str, deadline: Instant) {
        self.set_dormant_for_peer(
            Self::test_peer_key_from_name(peer_name),
            peer_name,
            deadline,
        );
    }

    fn set_with_deadline_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        tunnel: impl Into<String>,
        deadline_unix_ms: Option<u64>,
        link: Option<(&'static str, bool)>,
        contact: Option<SessionContact>,
    ) {
        let (carrier, quantum_safe) = link.unzip();
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let mut tunnel = TunnelState::from_label(tunnel.into());
        let computer = peers.get(&peer_key).is_some_and(|entry| entry.computer);
        let unpaired_there = !matches!(tunnel, TunnelState::Established | TunnelState::Unpaired)
            && peers
                .get(&peer_key)
                .is_some_and(|entry| entry.unpaired_there);
        let transport_fault = if tunnel.forgets_faults() {
            None
        } else {
            peers
                .get(&peer_key)
                .and_then(|entry| entry.transport_fault.clone())
        };
        if computer
            && (matches!(
                tunnel,
                TunnelState::Dialing | TunnelState::AwaitingDial | TunnelState::Dormant
            ) || tunnel.as_label() == TUNNEL_GRACE_ELAPSED)
        {
            tunnel = TunnelState::Away;
        }
        let away_since_ms = if tunnel == TunnelState::Established || !computer {
            None
        } else {
            Some(
                peers
                    .get(&peer_key)
                    .and_then(|entry| entry.away_since_ms)
                    .unwrap_or_else(unix_now_ms),
            )
        };
        // Publish the contact cell and its generation with the tunnel state.
        // An older driver's observations cannot populate a new pairing's row.
        let unpaired = tunnel == TunnelState::Unpaired || tunnel.standing() == Standing::Removed;
        let (pairing_counter, last_seen_unix_ms, lets_us_add, our_app) =
            contact.unwrap_or_else(|| {
                peers.get(&peer_key).map_or_else(
                    || (None, Arc::new(AtomicU64::new(0)), None, None),
                    |entry| {
                        (
                            entry.pairing_counter,
                            Arc::clone(&entry.last_seen_unix_ms),
                            entry.lets_us_add.filter(|_| !unpaired),
                            entry.our_app.clone().filter(|_| !unpaired),
                        )
                    },
                )
            });
        let poisoned_ledger_epoch = peers
            .get(&peer_key)
            .and_then(|entry| entry.poisoned_ledger_epoch.clone());
        let catalog_refusal_reason = peers
            .get(&peer_key)
            .and_then(|entry| entry.catalog_refusal_reason.clone());
        let ledger_capacity = peers
            .get(&peer_key)
            .and_then(|entry| entry.ledger_capacity.clone());
        let catalog_sender_suppressed = peers
            .get(&peer_key)
            .map(|entry| entry.catalog_sender_suppressed)
            .unwrap_or(false);
        let authority_gate = peers
            .get(&peer_key)
            .and_then(|entry| entry.authority_gate.clone());
        // Subscriptions outlive tunnel transitions in health: the live count
        // tracks subscriptions that still exist, and the end counters cover the
        // whole process lifetime.
        let (subscriptions_live, subscription_ends_lagged, subscription_ends_module_restarted) =
            peers.get(&peer_key).map_or((0, 0, 0), |entry| {
                (
                    entry.subscriptions_live,
                    entry.subscription_ends_lagged,
                    entry.subscription_ends_module_restarted,
                )
            });
        let (gate_closed, gate_closed_reason) = match &authority_gate {
            Some(MutationGateState::Open) => (false, None),
            Some(MutationGateState::Closed(reason)) => (true, Some(reason.to_string())),
            None => (
                tunnel != TunnelState::Established,
                (tunnel != TunnelState::Established).then(|| tunnel.as_label().to_string()),
            ),
        };
        // The manager rewrites the same state on every turn; only a real
        // transition moves the time the state was entered.
        let since_unix_ms = peers
            .get(&peer_key)
            .filter(|entry| {
                entry.tunnel == tunnel
                    && entry.carrier == carrier
                    && entry.quantum_safe == quantum_safe
            })
            .map_or_else(unix_now_ms, |entry| entry.since_unix_ms);
        // A live session still has the name it learned when it started.
        // Its health updates must not overwrite a newer registry name.
        let renamed = peers.get(&peer_key).filter(|entry| entry.registry_renamed);
        let registry_renamed = renamed.is_some();
        let name = renamed.map_or_else(|| peer_name.to_owned(), |entry| entry.name.clone());
        peers.insert(
            peer_key,
            PeerHealthEntry {
                computer,
                transport_fault,
                unpaired_there,
                away_since_ms,
                name,
                registry_renamed,
                gate_closed_reason,
                gate_closed,
                poisoned_ledger_epoch,
                catalog_refusal_reason,
                ledger_capacity,
                subscriptions_live,
                subscription_ends_lagged,
                subscription_ends_module_restarted,
                catalog_sender_suppressed,
                authority_gate,
                tunnel,
                carrier,
                quantum_safe,
                since_unix_ms,
                last_seen_unix_ms,
                pairing_counter,
                lets_us_add,
                our_app,
                deadline_unix_ms,
            },
        );
    }

    pub(super) fn set_gate_closed_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        reason: impl Into<GateCloseReason>,
    ) {
        let reason = reason.into();
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            if !entry.registry_renamed {
                entry.name = peer_name.to_owned();
            }
            entry.authority_gate = Some(MutationGateState::Closed(reason.clone()));
            entry.gate_closed = true;
            entry.gate_closed_reason = Some(reason.to_string());
        }
    }

    pub(super) fn set_gate_open_for_peer(&self, peer_key: PublicKey, peer_name: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            if !entry.registry_renamed {
                entry.name = peer_name.to_owned();
            }
            entry.authority_gate = Some(MutationGateState::Open);
            entry.gate_closed = false;
            entry.gate_closed_reason = None;
        }
    }

    pub(super) fn set_poisoned_epoch_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        epoch: Option<String>,
    ) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            if !entry.registry_renamed {
                entry.name = peer_name.to_owned();
            }
            entry.poisoned_ledger_epoch = epoch;
            if entry.poisoned_ledger_epoch.is_some() {
                entry.authority_gate =
                    Some(MutationGateState::Closed(GateCloseReason::poisoned_epoch()));
                entry.gate_closed = true;
                entry.gate_closed_reason = Some("peer ledger epoch is poisoned".to_string());
            }
        }
    }

    /// Count a subscription that just opened for `peer_key`.
    pub(crate) fn subscription_opened_for_peer(&self, peer_key: PublicKey) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            entry.subscriptions_live = entry.subscriptions_live.saturating_add(1);
        }
    }

    /// Count the end of an open subscription of `peer_key`. `lagged` ends
    /// (the peer reads notices too slowly) and `module_restarted` ends (the
    /// local module lost the subscription) are also counted, so an operator
    /// can see which side struggles.
    pub(crate) fn subscription_ended_for_peer(&self, peer_key: PublicKey, reason: &str) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            entry.subscriptions_live = entry.subscriptions_live.saturating_sub(1);
            match reason {
                crate::subscription::END_LAGGED => {
                    entry.subscription_ends_lagged =
                        entry.subscription_ends_lagged.saturating_add(1);
                }
                crate::subscription::END_MODULE_RESTARTED => {
                    entry.subscription_ends_module_restarted =
                        entry.subscription_ends_module_restarted.saturating_add(1);
                }
                _ => {}
            }
        }
    }

    pub(super) fn set_catalog_refusal_for_peer(&self, peer_key: PublicKey, reason: Option<String>) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            entry.catalog_refusal_reason = reason;
        }
    }

    pub(super) fn enter_catalog_sender_suppression_for_peer(
        &self,
        peer_key: PublicKey,
        reason: String,
    ) -> bool {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = peers.get_mut(&peer_key) else {
            return false;
        };
        let entering = !entry.catalog_sender_suppressed;
        entry.catalog_sender_suppressed = true;
        entry.catalog_refusal_reason = Some(reason);
        entering
    }

    pub(super) fn leave_catalog_sender_suppression_for_peer(&self, peer_key: PublicKey) -> bool {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let Some(entry) = peers.get_mut(&peer_key) else {
            return false;
        };
        if !entry.catalog_sender_suppressed {
            return false;
        }
        entry.catalog_sender_suppressed = false;
        if entry
            .catalog_refusal_reason
            .as_deref()
            .is_some_and(|reason| reason.starts_with("catalog_sender_suppression:"))
        {
            entry.catalog_refusal_reason = None;
        }
        true
    }

    #[cfg(test)]
    pub(super) fn note_sender_catalog_suppression_log(&self) {
        self.sender_catalog_suppression_log_events
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(super) fn sender_catalog_suppression_log_count(&self) -> u64 {
        self.sender_catalog_suppression_log_events
            .load(Ordering::Relaxed)
    }

    pub(super) fn set_ledger_capacity_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
        (quota_rows, quota_bytes): (u64, u64),
        reservation_bytes: u64,
        local_execution_target: u64,
    ) {
        let guaranteed = quota_bytes.checked_div(reservation_bytes).unwrap_or(0);
        let ratio = if reservation_bytes == 0 {
            0.0
        } else {
            quota_bytes as f64 / reservation_bytes as f64
        };
        let mut warnings = Vec::new();
        if reservation_bytes > quota_bytes {
            warnings.push("peer_body_cap_exceeds_ledger_byte_quota".to_string());
            tracing::warn!(target: "runtime", name = peer_name, body_cap_bytes = reservation_bytes,
                quota_bytes,
                "the body cap of a peer exceeds its ledger byte quota");
        }
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = peers.get_mut(&peer_key) {
            entry.ledger_capacity = Some(LedgerCapacityHealth {
                quota_rows,
                quota_bytes,
                reservation_bytes,
                capacity_ratio: ratio,
                guaranteed_concurrent_admissions: guaranteed,
                local_execution_target,
                reservation_full_observed: false,
                refuses_changes: false,
                warnings,
            });
        }
    }

    #[cfg(test)]
    pub(super) fn set_ledger_capacity(
        &self,
        peer_name: &str,
        quota_bytes: u64,
        reservation_bytes: u64,
        local_execution_target: u64,
    ) {
        self.set_ledger_capacity_for_peer(
            Self::test_peer_key_from_name(peer_name),
            peer_name,
            (
                fed_core::profile::DEFAULT_MAX_LEDGER_ROWS_PER_PEER,
                quota_bytes,
            ),
            reservation_bytes,
            local_execution_target,
        );
    }

    fn observe_reservation_driven_ledger_full_for_peer(
        &self,
        peer_key: PublicKey,
        peer_name: &str,
    ) {
        let mut peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let Some(capacity) = peers
            .get_mut(&peer_key)
            .and_then(|entry| entry.ledger_capacity.as_mut())
        else {
            return;
        };
        capacity.reservation_full_observed = true;
        if capacity.guaranteed_concurrent_admissions < capacity.local_execution_target
            && !capacity
                .warnings
                .iter()
                .any(|warning| warning == "observed_reservation_pressure_below_execution_target")
        {
            capacity
                .warnings
                .push("observed_reservation_pressure_below_execution_target".to_string());
            tracing::warn!(target: "runtime", name = peer_name,
                capacity_count = capacity.guaranteed_concurrent_admissions,
                target_count = capacity.local_execution_target,
                "the ledger refused a peer's call because its reservations allow fewer calls than the local execution target");
        }
    }

    #[cfg(test)]
    pub(super) fn observe_reservation_driven_ledger_full(&self, peer_name: &str) {
        self.observe_reservation_driven_ledger_full_for_peer(
            Self::test_peer_key_from_name(peer_name),
            peer_name,
        );
    }

    fn set_ledger_refuses_changes(&self, peer_key: PublicKey, peer_name: &str, refuses: bool) {
        let mut peers = crate::lock_poison::lock(&self.peers);
        let Some(capacity) = peers
            .get_mut(&peer_key)
            .and_then(|entry| entry.ledger_capacity.as_mut())
        else {
            return;
        };
        if std::mem::replace(&mut capacity.refuses_changes, refuses) == refuses {
            return;
        }
        let (row_limit, byte_limit) = (capacity.quota_rows, capacity.quota_bytes);
        drop(peers);
        let peer_id = peer_key.fingerprint();
        if refuses {
            tracing::warn!(target: "runtime", %peer_id, name = peer_name, row_limit, byte_limit,
                "refusing the changes of a device: it has too many earlier ones that it hasn't confirmed");
        } else {
            tracing::info!(target: "runtime", %peer_id, name = peer_name,
                "accepting the changes of a device again");
        }
    }

    pub(super) fn ledger_quota_observer(
        self: &Arc<Self>,
        peer_key: PublicKey,
        peer_name: &str,
    ) -> Arc<dyn LedgerQuotaObserver> {
        Arc::new(HealthLedgerQuotaObserver {
            health: Arc::clone(self),
            peer_key,
            peer_name: peer_name.to_string(),
        })
    }

    pub(super) fn reserve_catalog_modules(
        self: &Arc<Self>,
        peer_fp: &str,
        candidate_modules: usize,
    ) -> Result<CatalogReservation, CatalogCapViolation> {
        let mut modules = self
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let previous = modules.get(peer_fp).copied();
        let current_total: usize = modules.values().copied().sum();
        let observed = current_total
            .saturating_sub(previous.unwrap_or(0))
            .saturating_add(candidate_modules);
        if observed > CLASS_B_TOTAL_MODULES {
            return Err(CatalogCapViolation {
                dimension: "total_modules",
                observed,
                limit: CLASS_B_TOTAL_MODULES,
            });
        }
        modules.insert(peer_fp.to_string(), candidate_modules);
        Ok(CatalogReservation {
            health: Arc::clone(self),
            peer_fp: peer_fp.to_string(),
            previous,
            committed: false,
        })
    }

    pub(super) fn release_catalog_modules(&self, peer_fp: &str) {
        self.catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(peer_fp);
    }

    #[cfg(test)]
    pub(super) fn catalog_module_total(&self) -> usize {
        self.catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .values()
            .copied()
            .sum()
    }

    pub(super) fn expose_profiles(&self) -> Option<Vec<(String, usize, usize)>> {
        crate::lock_poison::lock(&self.stored_policy)
            .expose_profiles
            .clone()
    }

    fn device_policy_report(&self) -> Option<StoredPolicyReport> {
        #[cfg(test)]
        if let Some(hook) = self.before_policy_snapshot.lock().unwrap().take() {
            hook();
        }
        crate::lock_poison::lock(&self.stored_policy).report.clone()
    }

    pub async fn report_async(
        self: &Arc<Self>,
    ) -> (
        HealthStatus,
        Option<String>,
        serde_json::Value,
        Option<Causes>,
    ) {
        // The snapshot takes several std mutexes; keep it off async workers.
        let health = Arc::clone(self);
        let (mut issues, metrics) = run_blocking("health snapshot", move || {
            let rendezvous = *crate::lock_poison::lock(&health.rendezvous);
            let replacement = health
                .audit_store()
                .and_then(|store| store.replacement().ok().flatten())
                .and_then(|row| {
                    crate::replacement::health_summary(&row).map(|sentence| {
                        HealthReason::new(sentence, causes::computer_replaced(row.at_ms))
                    })
                });
            let mut issues = health.issues();
            // A replaced computer is signed out too; describe the replacement first.
            issues.fallback_note = replacement.or_else(|| {
                let sentence = rendezvous.signed_out_summary()?;
                let cause = match rendezvous {
                    RendezvousHealth::DeviceRemoved => causes::computer_removed(),
                    RendezvousHealth::AccountDeleted => causes::account_deleted(),
                    _ => return Some(HealthReason::sentence_only(sentence)),
                };
                Some(HealthReason::new(sentence, cause))
            });
            (issues, health.snapshot())
        })
        .await
        .unwrap_or_else(|error| {
            let mut issues = HealthIssues::default();
            issues.degraded[0] = Some(HealthReason::new(CHECK_FAILED, causes::check_failed()));
            (issues, serde_json::json!({"error": error.to_string()}))
        });
        issues.identity_blocker = crate::lock_poison::lock(&self.identity_error)
            .as_ref()
            .and_then(IdentityBoot::needs_the_person);
        let identity_ready = issues.identity_blocker.is_none() && self.identity_ready();
        let status = if issues.identity_blocker.is_some() || issues.failing.is_some() {
            HealthStatus::Failing
        } else if issues.is_degraded() || !identity_ready {
            HealthStatus::Degraded
        } else {
            HealthStatus::Ok
        };
        (
            status,
            issues.summary(identity_ready),
            metrics,
            issues.causes(identity_ready),
        )
    }

    /// Whether this computer is connected to the account service now, so that
    /// the service can hand it relay pipes.
    pub(crate) fn account_connected(&self) -> bool {
        *crate::lock_poison::lock(&self.rendezvous) == RendezvousHealth::Connected
    }

    pub(super) fn signed_out(&self) -> bool {
        crate::lock_poison::lock(&self.rendezvous).signed_out()
    }

    pub(super) fn signed_in(&self) -> bool {
        crate::lock_poison::lock(&self.rendezvous).signed_in()
    }

    pub fn set_rendezvous(&self, status: RendezvousHealth) {
        let mut current = crate::lock_poison::lock(&self.rendezvous);
        // Not being signed in is what every sign-out looks like; keep the reason.
        if current.signed_out_summary().is_some() && status == RendezvousHealth::NotEnrolled {
            return;
        }
        *current = status;
        {
            let mut since = crate::lock_poison::lock(&self.account_unreachable_since);
            if matches!(
                status,
                RendezvousHealth::Unreachable | RendezvousHealth::ProxyFault(_)
            ) {
                since.get_or_insert_with(AccountOutage::start);
            } else {
                *since = None;
            }
        }
        if matches!(
            status,
            RendezvousHealth::Connected
                | RendezvousHealth::Disabled
                | RendezvousHealth::NotEnrolled
                | RendezvousHealth::AccountDeleted
                | RendezvousHealth::DeviceRemoved
                | RendezvousHealth::WaitingForApproval
        ) {
            self.set_rendezvous_credential_error(false);
        }
    }

    pub fn attach_renewal_health(&self, renewal: &Arc<crate::rdv_renew::Renewal>) {
        let _ = self.renewal_health.set(Arc::downgrade(renewal));
    }

    pub(crate) fn note_account_outage_time(&self) {
        if let Some(outage) = crate::lock_poison::lock(&self.account_unreachable_since).as_mut() {
            outage.looked(tokio::time::Instant::now());
        }
    }

    fn account_unreachable_note(&self) -> Option<HealthReason> {
        let outage = (*crate::lock_poison::lock(&self.account_unreachable_since))?;
        (outage.observed >= Duration::from_secs(86_400)).then(|| {
            HealthReason::new(
                format!(
                    "your CortexKit account couldn't be reached since {}",
                    fed_core::time::card_time_utc(&outage.wall_ms.to_string())
                ),
                causes::account_unreachable(Some(outage.wall_ms)),
            )
        })
    }

    fn failed_renewal_note(expiry: Option<u64>, now: u64) -> Option<HealthReason> {
        let expiry = expiry?;
        let remaining = expiry.checked_sub(now)?;
        (remaining > 0 && remaining < 14 * 86_400_000).then(|| {
            let date = fed_core::time::card_time_utc(&expiry.to_string());
            let date = date.split(' ').next().unwrap_or(&date);
            HealthReason::new(
                format!(
                    "the sign-in to your CortexKit account couldn't be renewed and ends on {date}"
                ),
                causes::sign_in_ending(expiry),
            )
        })
    }

    /// Publish only a fixed diagnostic code: credential errors can contain file
    /// paths, and must never become raw health payloads.
    pub fn set_rendezvous_credential_error(&self, invalid: bool) {
        self.rendezvous_credential_error
            .store(invalid, Ordering::Relaxed);
    }

    /// Whether only a new sign-in brings the account connection back, because the credential and
    /// the store's account don't make a sign-in together.
    pub(crate) fn set_sign_in_again(&self, needed: bool) {
        self.sign_in_again.store(needed, Ordering::Relaxed);
    }

    /// The account service closed this computer's connection because another one signed in with
    /// the same key.
    pub(crate) fn connection_superseded(&self) {
        self.shared_identity.connection_superseded();
    }

    /// Whether that happened twice within an hour, the last time less than an hour ago. It
    /// stays true while this computer is connected again.
    pub(super) fn identity_in_use_elsewhere(&self) -> bool {
        self.shared_identity.in_use_elsewhere()
    }

    pub fn set_saved_request_unreadable(&self, unreadable: bool) {
        self.saved_request_unreadable
            .store(unreadable, Ordering::Relaxed);
    }

    pub(crate) fn saved_request_unreadable(&self) -> bool {
        self.saved_request_unreadable.load(Ordering::Relaxed)
    }

    pub fn set_identity_unavailable(&self) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::Unavailable);
    }
    pub fn set_identity_waiting(&self) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::Waiting);
    }
    pub fn identity_attempt_failed(&self) -> bool {
        *crate::lock_poison::lock(&self.identity_error) == Some(IdentityBoot::Unavailable)
    }
    pub fn set_vault_upgrade_required(&self) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::UpgradeRequired);
    }
    pub fn set_identity_missing(&self) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::Missing);
    }
    pub fn set_identity_of_another_computer(&self) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::OfAnotherComputer);
    }
    pub(crate) fn set_identity_put_aside(&self, name: String) {
        *crate::lock_poison::lock(&self.identity_error) = Some(IdentityBoot::PutAside(name));
    }
    pub fn clear_identity_error(&self) {
        *crate::lock_poison::lock(&self.identity_error) = None;
    }
    pub fn identity_ready(&self) -> bool {
        crate::lock_poison::lock(&self.identity_error).is_none()
    }

    /// Whether the listen address could not be opened.
    pub fn listen_failed(&self) -> bool {
        crate::lock_poison::lock(&self.listen_failure).is_some()
    }

    /// Record that the listen address could not be opened, so health stays
    /// degraded and names the address until a restart.
    pub fn set_listen_failed(&self, address: &str, error: &std::io::Error) {
        let why = match error.kind() {
            std::io::ErrorKind::AddrInUse => "in_use",
            std::io::ErrorKind::PermissionDenied => "not_allowed",
            std::io::ErrorKind::AddrNotAvailable => "not_here",
            _ => "other",
        };
        let sentence = listen_failure_reason(address, error);
        let reason = if address.parse::<std::net::SocketAddr>().is_ok() {
            HealthReason::new(sentence, causes::address_unusable(address, why))
        } else {
            HealthReason::sentence_only(sentence)
        };
        *crate::lock_poison::lock(&self.listen_failure) = Some(ListenFailure {
            address: address.to_owned(),
            error: error.to_string(),
            reason,
        });
    }

    /// Set the time for the health note that changes of shared permissions can't be read.
    /// `None` takes the note away.
    pub(crate) fn set_records_unread_since(&self, since_ms: Option<u64>) {
        *crate::lock_poison::lock(&self.records_unread_since) = since_ms;
    }

    /// Returns what was set before.
    pub(crate) fn set_removal_unread(&self, unread: bool) -> bool {
        self.removal_unread.swap(unread, Ordering::Relaxed)
    }

    /// Record that the configured port was taken at startup, so this computer uses another
    /// one. A firewall rule has to name that one, so health says it until a restart.
    pub(crate) fn set_spare_port(&self, taken: u16, used: u16) {
        *crate::lock_poison::lock(&self.spare_port) = Some((taken, used));
    }

    pub fn set_candidate_publication(&self, status: CandidatePublicationHealth) {
        *self
            .candidate_publication
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = status;
    }

    /// Record a failed device-removal bus publish. The first failure of a run
    /// starts the 60 s window below; failures that follow keep its start, so
    /// a bus restart rides out without flapping. The error text stays in the
    /// publisher's log: health carries only the fixed `bus_unreachable`
    /// reason, never the error.
    pub(crate) fn note_bus_publish_failed(&self) {
        let mut bus = crate::lock_poison::lock(&self.bus_publish);
        if !matches!(*bus, BusPublishHealth::FailingSince(_)) {
            *bus = BusPublishHealth::FailingSince(tokio::time::Instant::now());
        }
    }

    /// Record a successful device-removal bus publish. Success ends the
    /// failure run, so health goes back to ok on the next check.
    pub(crate) fn note_bus_publish_succeeded(&self) {
        *crate::lock_poison::lock(&self.bus_publish) = BusPublishHealth::NoFailure;
    }

    /// An unconfigured hub is normal and ends any previous outage run.
    pub(crate) fn note_bus_not_set_up(&self) {
        *crate::lock_poison::lock(&self.bus_publish) = BusPublishHealth::NotSetUp;
    }

    fn bus_unreachable_duration(&self) -> Option<Duration> {
        crate::lock_poison::lock(&self.bus_publish).unreachable_duration()
    }

    pub fn set_wan_port_mapping(
        &self,
        state: crate::wan_mapping::MappingState,
        reachability: Option<crate::wan_mapping::WanReachabilityReport>,
    ) {
        *self
            .wan_port_mapping
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = (state, reachability);
    }

    pub(crate) fn set_local_network_refused(&self, refused: bool) {
        self.local_network_refused.store(refused, Ordering::Relaxed);
    }

    pub(super) fn local_network_refused(&self) -> bool {
        self.local_network_refused.load(Ordering::Relaxed)
    }

    /// The name under which macOS lists this process in its settings, if it
    /// runs in an app. A plain program is listed under its file name.
    pub(super) fn app_name(&self) -> Option<&str> {
        self.app_name
            .get_or_init(super::own_computer::own_app_name)
            .as_deref()
    }

    /// Must come before the first [`Self::app_name`].
    #[cfg(test)]
    pub(crate) fn set_app_name_for_test(&self, name: &str) {
        self.app_name.set(Some(name.to_owned())).unwrap();
    }

    pub(super) fn set_last_successful_poll_ms(&self, timestamp_ms: u64) {
        self.last_successful_poll_ms
            .store(timestamp_ms, Ordering::Relaxed);
    }

    pub(crate) fn observe_unverified_offer_drop(&self) {
        self.unverified_offers_dropped
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Install the WAN listener's source limits once it starts, so the
    /// snapshot can report lifetime drop totals. Dial-only processes never
    /// install one, and the totals read as zero until the listener does.
    pub(crate) fn set_inbound_source_limits(&self, limits: crate::listener_rate::SourceLimits) {
        *self
            .inbound_source_limits
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(limits));
    }

    /// Replace the source of this machine's own key record.
    pub fn set_own_key_record_source(&self, source: Arc<dyn OwnKeyRecordSource>) {
        *crate::lock_poison::write(&self.own_key_record) = source;
    }

    pub(super) fn own_key_record(&self) -> Option<KeyRecord> {
        self.own_key_record
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .current()
    }

    /// The sessions to rotate when this machine's own key record changes.
    pub(crate) fn own_record_sessions(&self) -> &Arc<OwnRecordSessions> {
        &self.own_record_sessions
    }

    fn identity_alerts(&self) -> std::sync::MutexGuard<'_, IdentityAlerts> {
        self.identity_alerts
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Record a peer's `key_record_seen` echo (N1 design §3.3), kind by kind.
    ///
    /// An echo for a kind is compared only while this machine serves that
    /// kind. A kind echoed above the served version alarms and is withheld
    /// from that peer only; one echoed at or below it, or absent from a
    /// present echo (the peer holds none of it), clears that peer's entry for
    /// the kind. A kind this machine serves nothing of (the vault is down, or
    /// does not hold it) is neither above nor an alarm: it is not being
    /// announced, so there is nothing to withhold, and the failed vault read
    /// already logs why. Rotating above the echo would not help there, so the
    /// alarm's advice would be wrong. Any entry already held for such a kind
    /// is left as it was. An absent echo changes nothing.
    pub(super) fn observe_key_record_echo(
        &self,
        fingerprint: &str,
        peer_name: &str,
        echoed: Option<&KeyRecordSeen>,
        own: Option<&KeyRecord>,
    ) {
        let Some(echoed) = echoed else {
            return;
        };
        let mut alerts = self.identity_alerts();
        let previous = alerts
            .key_record_echoes
            .get(fingerprint)
            .map(|(_, kinds)| kinds.clone())
            .unwrap_or_default();
        let mut next: BTreeMap<String, u64> = BTreeMap::new();
        for (kind, version) in echoed.versions() {
            match own.and_then(|own| own.get(kind)) {
                Some(served) => {
                    if *version > served.version {
                        next.insert(kind.clone(), *version);
                    }
                }
                None => {
                    if let Some(held) = previous.get(kind) {
                        next.insert(kind.clone(), *held);
                    }
                }
            }
        }
        if next.is_empty() {
            alerts.key_record_echoes.remove(fingerprint);
        } else {
            alerts
                .key_record_echoes
                .insert(fingerprint.to_string(), (peer_name.to_string(), next));
        }
    }

    /// Whether this machine's `kind` key at `own_version` is withheld from the
    /// peer with this fingerprint, because that peer echoed a higher version
    /// of that kind.
    pub(super) fn withholds_key_from(
        &self,
        fingerprint: &str,
        kind: &str,
        own_version: u64,
    ) -> bool {
        self.identity_alerts()
            .key_record_echoes
            .get(fingerprint)
            .and_then(|(_, kinds)| kinds.get(kind))
            .is_some_and(|echoed| *echoed > own_version)
    }

    pub(super) fn observe_machine_id_conflict(
        &self,
        fingerprint: &str,
        peer_name: &str,
        bound: &str,
        announced: &str,
    ) {
        self.identity_alerts().machine_id_conflicts.insert(
            fingerprint.to_string(),
            (
                peer_name.to_string(),
                bound.to_string(),
                announced.to_string(),
            ),
        );
    }

    pub(super) fn observe_key_record_warning(
        &self,
        fingerprint: &str,
        peer_name: &str,
        kind: &str,
        detail: String,
    ) {
        self.identity_alerts().key_record_warnings.insert(
            (fingerprint.to_string(), kind.to_string()),
            (peer_name.to_string(), detail),
        );
    }

    pub(super) fn clear_record_fact_alerts(&self, fingerprint: &str) {
        let mut alerts = self.identity_alerts();
        alerts.machine_id_conflicts.remove(fingerprint);
        alerts
            .key_record_warnings
            .retain(|(peer_fingerprint, _), _| peer_fingerprint != fingerprint);
    }

    pub(super) fn remove_peer_identity_alerts(&self, fingerprint: &str) {
        let mut alerts = self.identity_alerts();
        alerts.key_record_echoes.remove(fingerprint);
        alerts.machine_id_conflicts.remove(fingerprint);
        alerts
            .key_record_warnings
            .retain(|(peer_fingerprint, _), _| peer_fingerprint != fingerprint);
    }

    pub(super) fn identity_alerts_snapshot(&self) -> serde_json::Value {
        let alerts = self.identity_alerts();
        // One entry per (peer, kind) with that peer's own echoed version, not
        // a maximum: one hostile inflated echo must not set the remediation
        // target for the honest ones.
        let echoes: Vec<serde_json::Value> = alerts
            .key_record_echoes
            .iter()
            .flat_map(|(fingerprint, (peer, kinds))| {
                kinds.iter().map(move |(kind, echoed)| {
                    serde_json::json!({
                        "peer": peer,
                        "fingerprint": fingerprint,
                        "kind": kind,
                        "n": echoed.to_string(),
                    })
                })
            })
            .collect();
        let conflicts: Vec<serde_json::Value> = alerts
            .machine_id_conflicts
            .iter()
            .map(|(fingerprint, (peer, bound, announced))| {
                serde_json::json!({
                    "peer": peer,
                    "fingerprint": fingerprint,
                    "bound": bound,
                    "announced": announced,
                })
            })
            .collect();
        let warnings: Vec<serde_json::Value> = alerts
            .key_record_warnings
            .iter()
            .map(|((fingerprint, kind), (peer, detail))| {
                serde_json::json!({
                    "peer": peer,
                    "fingerprint": fingerprint,
                    "kind": kind,
                    "detail": detail,
                })
            })
            .collect();
        serde_json::json!({
            "key_record_echoes": echoes,
            "machine_id_conflicts": conflicts,
            "key_record_warnings": warnings,
        })
    }

    fn serialized_peers(&self) -> serde_json::Value {
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let mut name_counts = HashMap::<&str, usize>::new();
        for entry in peers.values() {
            *name_counts.entry(&entry.name).or_default() += 1;
        }

        let mut rows = peers
            .iter()
            .map(|(peer_key, entry)| {
                (
                    peer_key.fingerprint(),
                    entry.name.clone(),
                    serde_json::to_value(entry).expect("peer health entries serialize"),
                )
            })
            .collect::<Vec<_>>();
        rows.sort_by(|left, right| left.0.cmp(&right.0));
        let mut snapshot = serde_json::Map::new();
        for (fingerprint, name, entry) in rows {
            let report_key = if name_counts.get(name.as_str()).copied().unwrap_or(0) > 1 {
                format!("{name}#{fingerprint}")
            } else {
                name
            };
            snapshot.insert(report_key, entry);
        }
        serde_json::Value::Object(snapshot)
    }

    fn with_peer<T>(&self, peer: PublicKey, read: impl FnOnce(&PeerHealthEntry) -> T) -> Option<T> {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer)
            .map(read)
    }

    /// Everything health knows about one device, as of one moment.
    pub(super) fn peer_entry(&self, peer: PublicKey) -> Option<PeerHealthEntry> {
        self.with_peer(peer, PeerHealthEntry::clone)
    }

    pub(super) fn peer_name(&self, peer: PublicKey) -> Option<String> {
        self.with_peer(peer, |entry| entry.name.clone())
    }

    pub(super) fn peer_last_seen_ms(&self, peer: PublicKey) -> Option<u64> {
        self.with_peer(peer, PeerHealthEntry::last_seen_ms)
            .flatten()
    }

    pub(super) fn peer_established(&self, peer: PublicKey) -> bool {
        self.with_peer(peer, |entry| entry.tunnel == TunnelState::Established)
            .unwrap_or(false)
    }

    /// One device's entry as `health.check` shows it. Only for tests: code
    /// that needs a value reads the typed entry, where a renamed field doesn't
    /// look like a missing one.
    #[cfg(test)]
    pub(super) fn peer_snapshot(&self, peer_key: PublicKey) -> serde_json::Value {
        self.peers
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(&peer_key)
            .map(|entry| serde_json::to_value(entry).expect("peer health entries serialize"))
            .unwrap_or(serde_json::Value::Null)
    }

    pub(super) fn connectivity_snapshot(
        &self,
    ) -> (
        RendezvousHealth,
        crate::wan_mapping::MappingState,
        Option<crate::wan_mapping::WanReachabilityReport>,
    ) {
        let rendezvous = *crate::lock_poison::lock(&self.rendezvous);
        let (mapping, reachability) = crate::lock_poison::lock(&self.wan_port_mapping).clone();
        (rendezvous, mapping, reachability)
    }

    /// Snapshot for the health.check metrics payload.
    pub fn snapshot(&self) -> serde_json::Value {
        let profile = self.device_policy_report();
        let mut audit = self
            .audit_chain_broken
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(|row_id| serde_json::json!({"reason": "audit_chain_broken", "row_id": row_id}))
            .unwrap_or_else(|| serde_json::json!({}));
        if audit.get("reason").is_some() {
            if let Some(file) = self
                .audit_break_evidence
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .clone()
            {
                audit["evidence_file"] = file.into();
                audit["unacknowledged_breaks"] = self
                    .audit_unacknowledged_breaks
                    .load(std::sync::atomic::Ordering::Relaxed)
                    .into();
            }
        }
        // Retention removes a positional prefix. Report the age of its first
        // retained row, null for no retained row, and zero after clock rollback.
        audit["effective_retention_ms"] = self
            .audit_oldest_retained_ms
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .map(|stamp| unix_now_ms().saturating_sub(stamp))
            .into();
        if let Some(store) = self.audit_store() {
            audit["writes"] = serde_json::to_value(store.audit_write_health())
                .expect("audit write health serializes");
        }
        let peers = self.serialized_peers();
        let (rendezvous, wan_port_mapping, wan_reachability) = self.connectivity_snapshot();
        let rendezvous_credential_error = self
            .rendezvous_credential_error
            .load(Ordering::Relaxed)
            .then_some("local_device_credential_invalid");
        let bus = *crate::lock_poison::lock(&self.bus_publish);
        let bus_unreachable = bus.unreachable_duration().map(|_| "bus_unreachable");
        let candidate_publication = *self
            .candidate_publication
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let listen_error = crate::lock_poison::lock(&self.listen_failure)
            .as_ref()
            .map(|failure| serde_json::json!({"address": failure.address, "error": failure.error}));
        let last_successful_poll_ms = self.last_successful_poll_ms.load(Ordering::Relaxed);
        let unverified_offers_dropped = self.unverified_offers_dropped.load(Ordering::Relaxed);
        // Lifetime refused-handshake totals per limiter reason, plus the
        // last refusal time. The listener counts these under its own lock;
        // health only reads them, never degrades on them.
        let inbound_drops = self
            .inbound_source_limits
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|limits| limits.inbound_drop_totals());
        // `ledgered_in_flight` is the Busy gauge the manifest declares. The
        // daemon reads each declared gauge as an unsigned integer at the top
        // level of this object and waits for it to read 0 before it ends a
        // drain, so it must stay a top-level number under exactly this name.
        serde_json::json!({
            "ledgered_in_flight": self.serving_drain.ledgered_in_flight(),
            "draining": self.serving_drain.is_draining(),
            "peers": peers,
            "profile": profile,
            "audit": audit,
            "account": match rendezvous {
                RendezvousHealth::NotEnrolled => Some("not_enrolled"),
                RendezvousHealth::AccountDeleted => Some("account_deleted"),
                RendezvousHealth::DeviceRemoved => Some("device_removed"),
                _ => None,
            },
            "rendezvous": rendezvous,
            "rendezvous_credential_error": rendezvous_credential_error,
            "bus": matches!(bus, BusPublishHealth::NotSetUp).then_some("not_set_up"),
            "bus_unreachable": bus_unreachable,
            "identity_error": crate::lock_poison::lock(&self.identity_error).as_ref().map(IdentityBoot::code),
            "candidate_publication": candidate_publication,
            "listen_error": listen_error,
            "wan_port_mapping": wan_port_mapping,
            "wan_reachability": wan_reachability,
            "last_successful_poll_ms": last_successful_poll_ms,
            "unverified_offers_dropped": unverified_offers_dropped,
            "inbound_handshakes_dropped_msg1_rate": inbound_drops.map_or(0, |drops| drops.msg1_rate),
            "inbound_handshakes_dropped_source_half_open": inbound_drops.map_or(0, |drops| drops.source_half_open),
            "inbound_handshakes_dropped_global_half_open": inbound_drops.map_or(0, |drops| drops.global_half_open),
            "inbound_handshakes_last_drop_unix_ms": inbound_drops.and_then(|drops| (drops.last_drop_unix_ms != 0).then_some(drops.last_drop_unix_ms)),
            "identity": self.identity_alerts_snapshot(),
        })
    }

    /// A device that isn't connected is no fault, whatever its class: a phone
    /// sleeps, an app is closed, a computer is switched off. A device removed
    /// from the account doesn't count at all.
    ///
    /// A device is unavailable when this computer refuses it: its membership is
    /// suspended, or it came back with a trust backup or an older copy of the
    /// store and isn't confirmed.
    /// A computer is also unavailable when its ledger epoch is poisoned (its
    /// record of earlier calls contradicts this computer's), or its mutation
    /// gate (no changes are sent while it's closed) is closed for a reason other
    /// than the connection.
    ///
    /// The first boolean marks failure: nothing is connected and at least one
    /// device is unavailable, there are no devices and rendezvous is refused,
    /// or the account key does not match the saved key. A computer that only has to
    /// sign in again counts as signed out and not as refused. The second also
    /// includes an unavailable device beside a connected one, a session that
    /// ended in a fault with no good session since, a refused catalog, a device
    /// whose changes are refused because its ledger is full, and
    /// rendezvous, publication, profile, mapping, identity and audit problems.
    pub fn status(&self) -> (bool, bool) {
        let issues = self.issues();
        (issues.failing.is_some(), issues.is_degraded())
    }

    pub(super) fn issues(&self) -> HealthIssues {
        let policy_down = self
            .device_policy_report()
            .is_some_and(|report| report.status != StoredPolicyStatus::Current);
        let rendezvous = *crate::lock_poison::lock(&self.rendezvous);
        let candidate_publication = *self
            .candidate_publication
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let candidate_publication_down = matches!(
            candidate_publication,
            CandidatePublicationHealth::CannotEnumerate
        );
        let wan_port_mapping_down = matches!(
            self.wan_port_mapping
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .0,
            crate::wan_mapping::MappingState::Lost { degraded: true, .. }
        );
        let peers = self.peers.lock().unwrap_or_else(|p| p.into_inner());
        let mut total = 0;
        let mut available = false;
        let mut established = false;
        let mut down = 0;
        let mut paired = 0;
        let mut paired_down = 0;
        let mut transport_fault = false;
        let mut unpaired_there = Vec::new();
        let mut catalog_refused = false;
        let mut changes_refused = false;
        for (key, peer) in peers.iter() {
            if peer.unpaired_there {
                // This pairing is still saved here, but retrying it is not a
                // connection fault, regardless of what the latest dial saw.
                total += 1;
                paired += 1;
                unpaired_there.push((key.fingerprint(), peer.name.clone()));
                continue;
            }
            let standing = peer.tunnel.standing();
            if standing == Standing::Removed {
                continue;
            }
            total += 1;
            let pending_gate = peer.authority_gate.as_ref().is_some_and(|gate| match gate {
                MutationGateState::Open => false,
                MutationGateState::Closed(GateCloseReason::Other(reason)) => {
                    !gate_waits_for_connection(reason)
                }
                MutationGateState::Closed(GateCloseReason::PoisonedEpoch(_)) => true,
            });
            let peer_down = standing == Standing::Unavailable
                || (peer.computer && (peer.poisoned_ledger_epoch.is_some() || pending_gate));
            available |= standing == Standing::Connected;
            established |= peer.tunnel == TunnelState::Established;
            down += usize::from(peer_down);
            if peer.tunnel != TunnelState::Unpaired {
                paired += 1;
                paired_down += usize::from(peer_down);
            }
            transport_fault |= peer.transport_fault.is_some();
            catalog_refused |= peer.catalog_refusal_reason.is_some();
            changes_refused |= peer
                .ledger_capacity
                .as_ref()
                .is_some_and(|capacity| capacity.refuses_changes);
        }
        drop(peers);
        // The first echo above what this machine can open is enough: it is
        // how a machine restored from an old backup learns it.
        let newer_keys_at = {
            let alerts = self.identity_alerts();
            let mut devices = alerts
                .key_record_echoes
                .iter()
                .map(|(fingerprint, (name, _))| causes::target(fingerprint, Some(name)));
            devices
                .next()
                .map(|first| devices.next().is_none().then_some(first))
        };
        // The same one each time, whatever order the map has.
        let unpaired_there = unpaired_there.iter().min().map(|(fingerprint, name)| {
            HealthReason::new(
                unpaired_there_note(unpaired_there.len()),
                causes::removed_by_computer(causes::target(fingerprint, Some(name))),
            )
        });
        let audit_broken = crate::lock_poison::lock(&self.audit_chain_broken).is_some();
        let audit_unrecorded = self
            .audit_store()
            .is_some_and(|store| store.audit_rows_unrecorded());
        let store = self.audit_store();
        let unpaired_again = store.as_ref().and_then(|store| {
            let count = store.unpaired_again().len();
            unpaired_again_note(count)
                .map(|note| HealthReason::new(note, causes::unpaired_again(count as u64)))
        });
        // While the copy still counts, the summary of the replacement says so.
        let copy_not_told = store.as_ref().is_some_and(|store| {
            store.copy_not_told().unwrap_or(false)
                && matches!(store.replacement(), Ok(Some(row)) if row.state == crate::store::ReplacementState::Kept)
        });
        let devices_wait = store
            .as_ref()
            .is_some_and(|store| store.devices_wait_for_retirement_journal());
        let retirements_unreadable =
            !devices_wait && store.is_some_and(|store| store.retirement_journal_unreadable());
        // Without a sign-in that can be used, the service was never asked. While a new one
        // waits for approval, there is nothing more to do here.
        let sign_in_again = self.sign_in_again.load(Ordering::Relaxed)
            && matches!(
                rendezvous,
                RendezvousHealth::Refused | RendezvousHealth::Unreachable
            );
        let refused = "the device connection service refused the connection";
        let rendezvous_down = matches!(rendezvous, RendezvousHealth::Refused) && !sign_in_again;
        let rendezvous_failure = total == 0 && rendezvous_down;
        let rendezvous_reason = match rendezvous {
            RendezvousHealth::Refused if rendezvous_down && !rendezvous_failure => Some(
                HealthReason::new(refused, causes::account_refused_computer()),
            ),
            RendezvousHealth::ProxyFault(fault) => {
                use cortexkit_fed_client::internet::Fault;
                match fault {
                    Fault::ProxyUnreachable => Some("can't reach your CortexKit account: the network's proxy doesn't answer"),
                    Fault::ProxyRefused => Some("can't reach your CortexKit account: the network's proxy refused the connection"),
                    Fault::ProxyWantsSignIn => Some("can't reach your CortexKit account: the network's proxy wants a sign-in"),
                    Fault::Other => Some("can't reach your CortexKit account: the proxy set on this computer can't be used"),
                    _ => None,
                }.map(HealthReason::sentence_only)
            }
            _ => None,
        };
        let failing = if rendezvous == RendezvousHealth::AccountKeyMismatch {
            Some(HealthReason::new(
                "the account signing key does not match the saved key",
                causes::account_key_changed(),
            ))
        } else if !available && down > 0 {
            Some(HealthReason::new(
                if paired_down > 0 {
                    "no paired device can be reached"
                } else {
                    "no device connection is available"
                },
                causes::devices_cannot_connect(),
            ))
        } else if rendezvous_failure {
            Some(HealthReason::new(
                refused,
                causes::account_refused_computer(),
            ))
        } else {
            None
        };
        let devices_unavailable = (down > 0 && failing.is_none()).then(|| {
            let sentence = match paired_down {
                0 => {
                    return HealthReason::new(
                        "a device is unavailable",
                        causes::unpaired_device_fault(),
                    )
                }
                1 => format!("1 of {paired} paired devices is unavailable"),
                _ => format!("{paired_down} of {paired} paired devices are unavailable"),
            };
            HealthReason::new(
                sentence,
                causes::some_devices_cannot_connect(paired_down as u64, paired as u64),
            )
        });
        let listen_failure = crate::lock_poison::lock(&self.listen_failure)
            .as_ref()
            .map(|failure| failure.reason.clone());
        let spare_port = crate::lock_poison::lock(&self.spare_port).map(|(taken, used)| {
            HealthReason::new(
                spare_port_note(taken, used),
                causes::port_moved(&taken.to_string(), &used.to_string()),
            )
        });
        let records_unread = crate::lock_poison::lock(&self.records_unread_since).map(|since| {
            HealthReason::new(
                records_unread_note(since),
                causes::permissions_unread(since),
            )
        });
        let removal_unread = self.removal_unread.load(Ordering::Relaxed);
        let bus_unreachable = self.bus_unreachable_duration().map(|elapsed| {
            let minutes = elapsed.as_secs() / 60;
            let unit = if minutes == 1 { "minute" } else { "minutes" };
            HealthReason::new(
                format!("message bus unreachable for {minutes} {unit}"),
                causes::bus_unreachable(elapsed.as_millis() as u64),
            )
        });
        // A module-wide problem can affect every device, so put it ahead of
        // individual connection symptoms when only two reasons fit.
        HealthIssues {
            identity_blocker: None,
            failing,
            degraded: [
                // First, because only the person can end it.
                self.saved_request_unreadable().then(|| {
                    HealthReason::new(
                        crate::rdv_pending::UNREADABLE_REQUEST,
                        causes::saved_request_unreadable(),
                    )
                }),
                // Before what follows from it, such as devices that come and go.
                self.identity_in_use_elsewhere().then(|| {
                    HealthReason::new(IDENTITY_IN_USE_ELSEWHERE, causes::identity_in_two_places())
                }),
                devices_wait.then(|| {
                    HealthReason::new(DEVICES_WAIT_FOR_RETIREMENTS, causes::devices_held())
                }),
                audit_broken.then(|| {
                    HealthReason::new(
                        "device activity history could not be verified",
                        causes::history_broken(),
                    )
                }),
                audit_unrecorded
                    .then(|| HealthReason::new(AUDIT_ROWS_UNRECORDED, causes::history_not_kept())),
                newer_keys_at.map(|device| {
                    HealthReason::new(
                        "a paired device last saw newer keys for this computer",
                        with_device(causes::older_data_here(), device),
                    )
                }),
                bus_unreachable,
                rendezvous_reason,
                policy_down.then(|| {
                    HealthReason::new(
                        "could not read or apply saved device sharing settings",
                        causes::device_settings_unread(),
                    )
                }),
                listen_failure,
                devices_unavailable,
                candidate_publication_down.then(|| {
                    HealthReason::new(
                        "could not find network addresses to share with paired devices",
                        causes::no_network_address(),
                    )
                }),
                wan_port_mapping_down.then(|| {
                    HealthReason::new(
                        "the network route for incoming device connections was lost",
                        causes::router_port_lost(),
                    )
                }),
                changes_refused.then(|| {
                    HealthReason::new(
                        "a paired device can't change anything here; its change record is full",
                        causes::changes_full(),
                    )
                }),
                transport_fault.then(|| {
                    HealthReason::new(
                        "a connection to a paired device failed",
                        causes::device_link_failed(),
                    )
                }),
                catalog_refused.then(|| {
                    HealthReason::new(
                        "could not update which features are shared with a paired device",
                        causes::computer_lists_failed(),
                    )
                }),
            ],
            sign_in_again: sign_in_again
                .then(|| HealthReason::new(SIGN_IN_AGAIN, causes::sign_in_needed())),
            notes: [
                copy_not_told.then(|| HealthReason::new(COPY_NOT_TOLD, causes::sign_in_needed())),
                unpaired_there,
                unpaired_again,
                retirements_unreadable.then(|| {
                    HealthReason::new(RETIREMENTS_UNREADABLE, causes::unpaired_record_damaged())
                }),
                spare_port,
                removal_unread
                    .then(|| HealthReason::new(REMOVAL_UNREAD, causes::removal_too_new())),
                records_unread,
                (established && !sign_in_again && !self.saved_request_unreadable())
                    .then(|| self.account_unreachable_note())
                    .flatten(),
                rendezvous
                    .signed_in()
                    .then(|| {
                        Self::failed_renewal_note(
                            self.renewal_health
                                .get()
                                .and_then(std::sync::Weak::upgrade)
                                .and_then(|renewal| renewal.failed_renewal_expiry_ms()),
                            fed_core::time::now_ms(),
                        )
                    })
                    .flatten(),
            ],
            fallback_note: None,
        }
    }
}

impl LedgerQuotaObserver for HealthLedgerQuotaObserver {
    fn observe_lasting_full(&self) {
        self.health
            .set_ledger_refuses_changes(self.peer_key, &self.peer_name, true);
    }

    fn observe_admitted(&self) {
        self.health
            .set_ledger_refuses_changes(self.peer_key, &self.peer_name, false);
    }

    fn observe_reservation_driven_full(&self) {
        self.health
            .observe_reservation_driven_ledger_full_for_peer(self.peer_key, &self.peer_name);
    }
}

impl CatalogReservation {
    pub(super) fn commit(mut self, actual_modules: usize) {
        let mut modules = self
            .health
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if actual_modules == 0 {
            modules.remove(&self.peer_fp);
        } else {
            modules.insert(self.peer_fp.clone(), actual_modules);
        }
        self.committed = true;
    }
}

impl Drop for CatalogReservation {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let mut modules = self
            .health
            .catalog_modules
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(previous) = self.previous {
            modules.insert(self.peer_fp.clone(), previous);
        } else {
            modules.remove(&self.peer_fp);
        }
    }
}

#[cfg(test)]
mod credential_health_tests {
    use super::*;

    #[test]
    fn credential_health_reason_is_nullable_and_keeps_existing_status_values() {
        let health = HealthState::default();
        assert!(health.snapshot()["rendezvous_credential_error"].is_null());
        for recovered in [
            RendezvousHealth::Connected,
            RendezvousHealth::Disabled,
            RendezvousHealth::WaitingForApproval,
        ] {
            health.set_rendezvous(RendezvousHealth::Refused);
            health.set_rendezvous_credential_error(true);
            let snapshot = health.snapshot();
            assert_eq!(snapshot["rendezvous"], "refused");
            assert_eq!(
                snapshot["rendezvous_credential_error"],
                "local_device_credential_invalid"
            );
            health.set_rendezvous(recovered);
            assert!(health.snapshot()["rendezvous_credential_error"].is_null());
        }
    }
}

#[cfg(test)]
mod tunnel_transition_time_tests {
    use super::*;

    /// `since_unix_ms` is the time of the last tunnel transition. The manager
    /// rewrites the same state on every turn, so a peer that has been dialling
    /// for a day must not report that it started a minute ago.
    #[test]
    fn rewriting_the_same_tunnel_state_keeps_its_transition_time() {
        let health = HealthState::default();
        let peer = DeviceKeypair::generate().unwrap().public();
        health.set_for_peer(peer, "peer", "dialing");
        // Stand in for a state entered long ago.
        health
            .peers
            .lock()
            .unwrap()
            .get_mut(&peer)
            .unwrap()
            .since_unix_ms = 1;
        health.set_for_peer(peer, "peer", "dialing");
        assert_eq!(health.peers.lock().unwrap()[&peer].since_unix_ms, 1);
        health.set_for_peer(peer, "peer", "awaiting_dial");
        assert!(
            health.peers.lock().unwrap()[&peer].since_unix_ms > 1,
            "a real transition must restamp the time"
        );
    }
}

#[cfg(test)]
#[path = "health_tests.rs"]
mod health_tests;

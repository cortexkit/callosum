use super::*;
use fed_core::remote_pair::{self as wire, Class, RefusalCode};
use std::{collections::HashMap, num::NonZeroU64, time::Duration};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct RemotePairPermission {
    pub phone: bool,
    pub app: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub one_app: bool,
    /// Introduce other computers (fed-wire §3.12).
    pub computer: bool,
}

impl RemotePairPermission {
    fn allows(self, class: Class) -> bool {
        match class {
            Class::Phone => self.phone,
            Class::App => self.app,
        }
    }
}

/// How long after a pairing the other computer may add its first app without
/// the vault hold.
const FIRST_APP_LIFETIME: Duration = Duration::from_secs(10 * 60);

/// One pairing whose question on this computer also allowed Alfonso to use the
/// sign-ins and keys here.
struct FirstApp {
    /// The pairing that the person confirmed. A new pairing with the same
    /// computer has another generation, so this one no longer matches.
    generation: u64,
    until: tokio::time::Instant,
    /// The same moment on the system clock, which also runs while the computer
    /// sleeps.
    until_ms: u64,
}

/// The pairings whose first app starts without the vault hold, by the key of
/// the computer that may add it.
///
/// This is deliberately kept in memory only. After a restart nobody can tell
/// whether the person still sits at both computers, so the hold applies.
#[derive(Default)]
pub(crate) struct FirstApps(std::sync::Mutex<HashMap<PublicKey, FirstApp>>);

impl FirstApps {
    /// After a panic the entries may be out of date, and an entry gives access.
    /// So they are dropped, and every app starts with the vault hold.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<PublicKey, FirstApp>> {
        crate::lock_poison::lock_or_refuse(&self.0).unwrap_or_else(|poisoned| {
            let mut apps = poisoned.into_inner();
            apps.clear();
            apps
        })
    }

    /// A pairing with `computer` was saved. `generation` is that pairing's if
    /// its question named the sign-ins and keys, otherwise `None`.
    pub(super) fn paired(&self, computer: PublicKey, generation: Option<u64>) {
        let mut apps = self.lock();
        apps.remove(&computer);
        if let Some(generation) = generation {
            apps.insert(
                computer,
                FirstApp {
                    generation,
                    until: tokio::time::Instant::now() + FIRST_APP_LIFETIME,
                    until_ms: fed_core::time::now_ms() + FIRST_APP_LIFETIME.as_millis() as u64,
                },
            );
        }
    }
}

/// Whether the app that `window` adds is the first one its pairing allowed.
fn starts_without_hold(apps: &HashMap<PublicKey, FirstApp>, window: &RemotePairWindow) -> bool {
    window.class == Class::App
        && apps.get(&window.confirmer).is_some_and(|first| {
            first.generation == window.confirmer_generation
                && tokio::time::Instant::now() < first.until
                && fed_core::time::now_ms() < first.until_ms
        })
}

#[derive(Debug, Clone)]
pub struct RemotePairDevice {
    pub key: PublicKey,
    pub name: Option<String>,
    pub platform: String,
    pub class: Option<Class>,
    /// New whenever the device joins the account again. The supersession
    /// generation isn't kept, because it also rises when the device changes its
    /// addresses, which mustn't end an attempt.
    pub(super) enrollment_id: String,
}

pub(super) fn registered_device(
    conn: &rusqlite::Connection,
    key: PublicKey,
) -> rusqlite::Result<Option<RemotePairDevice>> {
    let Some(name) = pairing::live_device(conn, key)? else {
        return Ok(None);
    };
    let hex = key.to_hex();
    let record = conn
        .query_row(
            "SELECT platform, enrollment_id, capabilities
         FROM rdv_registry_platform WHERE peer_pubkey_hex = ?1 AND enrollment_id IS NOT NULL
         AND supersession_generation IS NOT NULL AND capabilities IS NOT NULL",
            [&hex],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get(1)?,
                    super::rendezvous::registry_row_serves(row, 2)?,
                ))
            },
        )
        .optional()?;
    let Some((platform, enrollment_id, serves)) = record else {
        return Ok(None);
    };
    let class = match platform.as_str() {
        "ios" | "android" => Some(Class::Phone),
        "macos" | "windows" | "linux" if !serves => Some(Class::App),
        _ => None,
    };
    Ok(Some(RemotePairDevice {
        key,
        name,
        platform,
        class,
        enrollment_id,
    }))
}

pub(super) fn verified_generation(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    class: &str,
) -> rusqlite::Result<Option<u64>> {
    let hex = peer.to_hex();
    if rdv_is_tombstoned_conn(conn, &hex)? {
        return Ok(None);
    }
    conn.query_row(
        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1
         AND provenance = ?2 AND device_class = ?3 AND resync_required = 0
         AND gone_from_account = 0",
        rusqlite::params![
            hex,
            super::roster::encode_provenance(Provenance::Local(LocalTrust::Verified)),
            class
        ],
        |row| sql_unsigned(row, 0),
    )
    .optional()
}

/// The key, in hex, of the computer that added this device here, if that's how
/// the pairing with this counter came about.
pub(super) fn added_by_conn(
    conn: &rusqlite::Connection,
    device: &str,
    counter: u64,
) -> rusqlite::Result<Option<String>> {
    conn.query_row(
        "SELECT confirmer FROM remote_pair_grants
         WHERE peer_pubkey_hex = ?1 AND pairing_generation = ?2",
        rusqlite::params![device, sql_integer(counter)?],
        |row| row.get(0),
    )
    .optional()
}

pub(super) fn permission_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    generation: u64,
) -> rusqlite::Result<RemotePairPermission> {
    Ok(conn.query_row(
        "SELECT phone, app, computer, one_app FROM remote_pair_permissions WHERE peer_pubkey_hex = ?1 AND pairing_generation = ?2",
        rusqlite::params![peer_hex, sql_integer(generation)?],
        |row| Ok(RemotePairPermission { phone: row.get(0)?, app: row.get(1)?, computer: row.get(2)?, one_app: row.get(3)? }),
    ).optional()?.unwrap_or_default())
}

pub(super) fn computer_permission_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
) -> rusqlite::Result<Option<(u64, RemotePairPermission)>> {
    verified_generation(conn, peer, "computer")?
        .map(|generation| {
            permission_conn(conn, &peer.to_hex(), generation)
                .map(|permission| (generation, permission))
        })
        .transpose()
}

fn allow_confirmer(
    conn: &rusqlite::Connection,
    key: PublicKey,
    generation: u64,
    class: Class,
    device: PublicKey,
) -> rusqlite::Result<Result<bool, RefusalCode>> {
    if verified_generation(conn, key, "computer")? != Some(generation)
        || pairing::live_device(conn, key)?.is_none()
    {
        return Ok(Err(RefusalCode::NotPaired));
    }
    let hex = key.to_hex();
    let permission = permission_conn(conn, &hex, generation)?;
    if !permission.allows(class) {
        return Ok(Err(RefusalCode::NotAllowed));
    }
    if class != Class::App || !permission.one_app {
        return Ok(Ok(false));
    }
    if super::introduce::held_after_restore(conn, &hex)? {
        return Ok(Err(RefusalCode::NotPaired));
    }
    let occupied = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
             WHERE g.confirmer = ?1 AND g.peer_pubkey_hex <> ?2
                 AND g.pairing_generation = r.ceremony_counter AND r.device_class = 'app'
                 AND r.provenance = ?3 AND r.gone_from_account = 0)",
        rusqlite::params![
            hex,
            device.to_hex(),
            super::roster::encode_provenance(Provenance::Local(LocalTrust::Verified))
        ],
        |row| row.get::<_, bool>(0),
    )?;
    if occupied {
        return Ok(Err(RefusalCode::NotAllowed));
    }
    let without_hold = conn.query_row(
        "SELECT one_app_without_hold FROM remote_pair_permissions WHERE peer_pubkey_hex = ?1",
        [&hex],
        |row| row.get(0),
    )?;
    Ok(Ok(without_hold))
}

/// Allow the computer just paired to add its own app (Alfonso), other computers, or both.
pub(super) fn grant_computer_permissions_tx(
    tx: &rusqlite::Transaction<'_>,
    hex: &str,
    one_app_without_hold: Option<bool>,
    computer: bool,
) -> rusqlite::Result<()> {
    let before = super::consent_key::voucher_before(tx, hex)?;
    tx.execute(
        "INSERT INTO remote_pair_permissions
             (peer_pubkey_hex, pairing_generation, phone, app, computer, one_app, one_app_without_hold)
         SELECT peer_pubkey_hex, ceremony_counter, 0, ?2, ?3, ?2, ?4
         FROM roster WHERE peer_pubkey_hex = ?1",
        rusqlite::params![
            hex,
            one_app_without_hold.is_some(),
            computer,
            one_app_without_hold.unwrap_or(false),
        ],
    )?;
    super::consent_key::voucher_after(tx, hex, before)
}

pub(super) struct ApprovedRemoteDevice<'a> {
    pub device: PublicKey,
    pub class: Class,
    pub lineage: Option<&'a str>,
    pub roster_version: u64,
    pub ended: bool,
    pub stored_device: Option<(PublicKey, &'a str)>,
    pub group: Option<String>,
    pub proof: super::android_proof::PhoneProof<'a>,
    pub confirmer: PublicKey,
    pub without_hold: bool,
    pub now: u64,
}

/// Write a remote device grant after the caller has checked its live approval
/// or confirmed window, using the same snapshot as this write.
pub(super) fn write_approved_remote_device_tx(
    tx: &rusqlite::Transaction<'_>,
    journal: &mut File,
    data_dir: &Path,
    grant: ApprovedRemoteDevice<'_>,
) -> rusqlite::Result<Option<u64>> {
    let hex = grant.device.to_hex();
    // The device's old row can still name an enrollment in a former account.
    let saved = pairing::saved_pairing(tx, grant.device)?;
    let replaces = pairing::takes_over_row(tx, &hex, saved)?;
    let adopted =
        !replaces || pairing::adopt_enrollment(tx, &hex, grant.roster_version, grant.lineage)?;
    let granted = adopted
        && roster_cli_compare_and_grant_tx(
            tx,
            &hex,
            grant.lineage,
            grant.roster_version,
            None,
            false,
        )
        .map_err(|error| rusqlite::Error::InvalidParameterName(error.to_string()))?;
    if !granted {
        return Ok(None);
    }
    note_known_retirement_tx(tx, journal, data_dir, &hex)?;
    tx.execute(
        "UPDATE roster SET device_class = ?2 WHERE peer_pubkey_hex = ?1",
        rusqlite::params![hex, grant.class.as_str()],
    )?;
    if grant.class == Class::Phone {
        super::android_proof::record_proof_conn(tx, grant.device, grant.proof, grant.now)?;
    }
    if let Some((own, name)) = grant.stored_device {
        if grant.ended {
            super::paired_devices::forget_replaced_device(tx, grant.device)?;
        }
        super::paired_devices::record_paired_device(
            tx,
            own,
            PairedDevice {
                public_key: grant.device,
                name: name.to_owned(),
                address: None,
                bind_session: String::new(),
                permission_group: grant.group,
            },
        )?;
    }
    let generation = tx.query_row(
        "SELECT ceremony_counter FROM roster WHERE peer_pubkey_hex = ?1",
        [&hex],
        |row| sql_unsigned(row, 0),
    )?;
    tx.execute(
        "INSERT INTO remote_pair_grants (peer_pubkey_hex, pairing_generation, confirmer, vault_held)
         VALUES (?1, ?2, ?3, ?4)",
        rusqlite::params![hex, sql_integer(generation)?, grant.confirmer.to_hex(), !grant.without_hold],
    )?;
    Ok(Some(generation))
}

impl FedStore {
    /// The account device rule used for the trusted desktop route.
    pub fn remote_pair_account_app(&self, device: PublicKey) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| account_app_conn(conn, device))
    }

    /// Find a current pairing whose approval permits the local desktop app.
    pub(crate) fn added_app_target(
        &self,
        fingerprint: &str,
        app: PublicKey,
        previous_app: Option<PublicKey>,
    ) -> Result<Option<(PublicKey, u64)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            if !account_app_conn(&tx, app)? {
                return Ok(None);
            }
            if let Some(previous) = previous_app.filter(|previous| *previous != app) {
                if account_app_conn(&tx, previous)? {
                    return Ok(None);
                }
            }
            for (peer, entry) in super::roster::roster_entries_conn(&tx)? {
                if peer.fingerprint() != fingerprint {
                    continue;
                }
                let hex = peer.to_hex();
                let Some((generation, permission)) = computer_permission_conn(&tx, peer)? else {
                    return Ok(None);
                };
                if permission.one_app
                    && pairing::live_device(&tx, peer)?.is_some()
                    && !super::introduce::held_after_restore(&tx, &hex)?
                    && !super::cpair::computer_pairing_ended_by_rejoin(&tx, &hex, Some(&entry))?
                {
                    return Ok(Some((peer, generation)));
                }
                return Ok(None);
            }
            Ok(None)
        })
    }

    pub fn remote_pair_computer_generation(
        &self,
        peer: PublicKey,
    ) -> Result<Option<u64>, StoreError> {
        self.remote_pair_verified_generation(peer, "computer")
    }

    pub fn remote_pair_verified_generation(
        &self,
        peer: PublicKey,
        class: &str,
    ) -> Result<Option<u64>, StoreError> {
        self.store
            .with_conn(|conn| verified_generation(conn, peer, class))
    }

    pub fn remote_pair_permission(
        &self,
        peer: PublicKey,
    ) -> Result<Option<(u64, RemotePairPermission)>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            computer_permission_conn(&tx, peer)
        })
    }

    pub fn remote_pair_permission_set(
        &self,
        peer: PublicKey,
        generation: u64,
        expected: RemotePairPermission,
        permission: RemotePairPermission,
    ) -> Result<bool, StoreError> {
        // Taken before the write, so that no app can be saved between the
        // change and the end of what the pairing allowed.
        let mut first_apps = self.first_apps.lock();
        let changed = expected != permission;
        let saved = with_hello_sensitive_write_transaction(self, |tx| {
            if verified_generation(tx, peer, "computer")? != Some(generation)
                || permission_conn(tx, &peer.to_hex(), generation)? != expected
            {
                return Ok((false, false));
            }
            if !changed {
                return Ok((true, false));
            }
            let hex = peer.to_hex();
            let before = super::consent_key::voucher_before(tx, &hex)?;
            tx.execute(
                "INSERT INTO remote_pair_permissions (peer_pubkey_hex, pairing_generation, phone, app, computer, one_app)
                  VALUES (?1, ?2, ?3, ?4, ?5, ?6) ON CONFLICT(peer_pubkey_hex) DO UPDATE SET
                 pairing_generation = excluded.pairing_generation, phone = excluded.phone, app = excluded.app,
                  computer = excluded.computer, one_app = excluded.one_app,
                  one_app_without_hold = CASE WHEN excluded.one_app = 1 THEN one_app_without_hold ELSE 0 END",
                rusqlite::params![hex, sql_integer(generation)?, permission.phone, permission.app, permission.computer, permission.one_app],
            )?;
            super::consent_key::voucher_after(tx, &hex, before)?;
            Ok((true, true))
        })?;
        if saved && changed {
            // Without this, allowing apps again would also bring back what the
            // withdrawn permission had ended.
            if !(expected.app && permission.app) || (expected.one_app && !permission.one_app) {
                first_apps.remove(&peer);
            }
            drop(first_apps);
            self.management_signals.remote_pairing_changed();
            self.management_signals.introductions_changed();
            if expected.app != permission.app {
                self.management_signals.pairing_changed();
            }
        }
        Ok(saved)
    }

    /// The devices whose yes could really be that of `computer`: those that it added
    /// here (what the device list shows as its `confirmed_devices`), and those whose
    /// approval key it vouched for. An entry that can't be read is an error, so that
    /// nobody is missing.
    pub fn remote_pair_devices_of(
        &self,
        computer: PublicKey,
    ) -> Result<std::collections::HashSet<PublicKey>, StoreError> {
        self.store.with_conn(|conn| {
            let devices = conn
                .prepare_cached(
                    "SELECT g.peer_pubkey_hex FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
                     WHERE g.confirmer = ?1 AND g.pairing_generation = r.ceremony_counter
                     UNION SELECT peer_pubkey_hex FROM consent_keys WHERE vouched_by = ?1",
                )?
                .query_map([computer.to_hex()], |row| row.get::<_, String>(0))?
                .map(|hex| PublicKey::from_hex(&hex?).map_err(|_| rusqlite::Error::InvalidQuery))
                .collect();
            devices
        })
    }

    pub fn remote_pair_vault_hold(&self, peer: PublicKey) -> Result<Option<u64>, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT g.pairing_generation FROM remote_pair_grants g JOIN roster r USING (peer_pubkey_hex)
                 WHERE g.peer_pubkey_hex = ?1 AND g.pairing_generation = r.ceremony_counter AND g.vault_held = 1",
                [peer.to_hex()], |row| sql_unsigned(row, 0),
            ).optional()
        })
    }

    pub fn remote_pair_vault_hold_clear(
        &self,
        peer: PublicKey,
        generation: u64,
    ) -> Result<bool, StoreError> {
        let cleared = with_write_transaction(self, |tx| {
            if verified_generation(tx, peer, "phone")? != Some(generation)
                && verified_generation(tx, peer, "app")? != Some(generation)
            {
                return Ok(false);
            }
            let updated = tx.execute(
                "UPDATE remote_pair_grants SET vault_held = 0 WHERE peer_pubkey_hex = ?1
                 AND pairing_generation = ?2 AND vault_held = 1",
                rusqlite::params![peer.to_hex(), sql_integer(generation)?],
            )?;
            Ok(updated == 1)
        })?;
        if cleared {
            self.management_signals.remote_pairing_changed();
        }
        Ok(cleared)
    }

    pub fn remote_pair_devices(&self, own: PublicKey) -> Result<Vec<RemotePairDevice>, StoreError> {
        self.store.with_conn(|conn| {
            let tx = conn.unchecked_transaction()?;
            let keys = tx
                .prepare("SELECT peer_pubkey_hex FROM qr_account_devices ORDER BY peer_pubkey_hex")?
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let mut devices = Vec::new();
            for hex in keys {
                let Ok(key) = PublicKey::from_hex(&hex) else {
                    continue;
                };
                if key != own {
                    if let Some(device) = registered_device(&tx, key)? {
                        devices.push(device);
                    }
                }
            }
            Ok(devices)
        })
    }
}

fn account_app_conn(conn: &rusqlite::Connection, device: PublicKey) -> rusqlite::Result<bool> {
    Ok(registered_device(conn, device)?.is_some_and(|row| row.class == Some(Class::App)))
}

#[derive(Clone, PartialEq, Eq)]
pub struct RemotePairProfile {
    pub name: String,
    pub digest: wire::Hash,
}

fn remote_pair_profile_conn(
    conn: &rusqlite::Connection,
    class: Class,
) -> rusqlite::Result<Option<RemotePairProfile>> {
    use sha2::{Digest, Sha256};
    conn.query_row(
        "SELECT permission_groups.name, permission_groups.expose, permission_groups.share_operations
           FROM remote_pair_groups JOIN permission_groups ON permission_groups.name = remote_pair_groups.permission_group
          WHERE remote_pair_groups.class = ?1",
        [class.as_str()],
        |row| {
            let expose: String = row.get(1)?;
            let share: String = row.get(2)?;
            let bytes = format!("[{expose},{share}]");
            Ok(RemotePairProfile { name: row.get(0)?, digest: Sha256::digest(bytes.as_bytes()).into() })
        },
    ).optional()
}

#[derive(Clone)]
pub struct RemotePairWindow {
    pub wire: wire::Window,
    pub confirmer: PublicKey,
    pub confirmer_generation: u64,
    pub session_id: String,
    pub device: RemotePairDevice,
    pub class: Class,
    pub profile: Option<RemotePairProfile>,
    pub deadline_ms: u64,
    lineage: Option<String>,
    roster_version: u64,
}

pub struct RemotePairOpen<'a> {
    pub own: PublicKey,
    pub confirmer: PublicKey,
    pub confirmer_generation: u64,
    pub session_id: &'a str,
    pub device: PublicKey,
    pub class: Class,
    pub profile: Option<RemotePairProfile>,
    pub id: wire::WindowId,
}

fn refusal(code: RefusalCode) -> wire::OpenRefusal {
    wire::OpenRefusal::Plain(code)
}

fn audit(
    tx: &rusqlite::Transaction<'_>,
    window: &RemotePairWindow,
    outcome: &str,
    refunded: bool,
    without_hold: bool,
    now: u64,
) -> rusqlite::Result<()> {
    pair_audit(
        tx,
        (
            window.device.key,
            window.confirmer,
            window.class.as_str(),
            window.wire.id,
        ),
        outcome,
        refunded,
        without_hold,
        now,
    )
}

fn pair_audit(
    tx: &rusqlite::Transaction<'_>,
    (device, confirmer, class, id): (PublicKey, PublicKey, &str, wire::WindowId),
    outcome: &str,
    refunded: bool,
    without_hold: bool,
    now: u64,
) -> rusqlite::Result<()> {
    let mut detail = serde_json::json!({
        "confirmer": confirmer.fingerprint(),
        "class": class,
        "window_id": hex::encode(id),
        "hourly_refund": refunded.then_some("crossed_authenticated_legs_before_transcript"),
    });
    if without_hold {
        detail["vault_hold"] = "none_first_app_allowed_by_pairing".into();
    }
    append_audit_rows_tx(
        tx,
        &[AuditEvent {
            ts_unix_ms: now,
            peer_fingerprint: device.fingerprint(),
            incarnation: String::new(),
            seq: 0,
            module: "callosum".into(),
            tool: "remote_pair".into(),
            decision: outcome.into(),
            outcome: Some(outcome.into()),
            duration_ms: None,
            detail: Some(detail.to_string()),
        }],
    )?;
    Ok(())
}

fn receipt(
    tx: &rusqlite::Transaction<'_>,
    window: &RemotePairWindow,
    transcript: Option<&wire::Hash>,
    pairing: Option<&str>,
    now: u64,
) -> rusqlite::Result<()> {
    tx.execute(
        "INSERT INTO remote_pair_receipts (device, window_id, generation, transcript, pairing_id, expires_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![window.device.key.to_hex(), window.wire.id, sql_integer(window.wire.generation.get())?,
            transcript.map(|hash| hash.as_slice()), pairing, sql_integer(now.saturating_add(1000 * wire::RECEIPT_LIFETIME_S))?],
    )?;
    Ok(())
}

fn reap_dead(tx: &rusqlite::Transaction<'_>, now: u64, restarting: bool) -> rusqlite::Result<bool> {
    let mut refunds = tx.prepare(
        "SELECT window_id, generation, device, confirmer, class FROM remote_pair_windows
        WHERE (?2 OR deadline_ms <= ?1) AND crossed = 1 AND transcript IS NULL ORDER BY generation",
    )?;
    let refunds = refunds
        .query_map(rusqlite::params![sql_integer(now)?, restarting], |row| {
            let key = |column| {
                PublicKey::from_hex(&row.get::<_, String>(column)?)
                    .map_err(|_| rusqlite::Error::InvalidQuery)
            };
            Ok((
                row.get::<_, wire::WindowId>(0)?,
                sql_unsigned::<u64>(row, 1)?,
                key(2)?,
                key(3)?,
                row.get::<_, String>(4)?,
            ))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    for (id, generation, device, confirmer, class) in refunds {
        if tx.execute(
            "DELETE FROM remote_pair_opens WHERE confirmer = ?1 AND generation = ?2",
            rusqlite::params![confirmer.to_hex(), sql_integer(generation)?],
        )? != 0
        {
            pair_audit(
                tx,
                (device, confirmer, &class, id),
                RefusalCode::Expired.as_str(),
                true,
                false,
                now,
            )?;
        }
    }
    tx.execute(
        "INSERT INTO remote_pair_receipts (device, window_id, generation, transcript, pairing_id, expires_ms)
         SELECT w.device, w.window_id, w.generation, w.transcript, NULL, ?3
         FROM remote_pair_windows w LEFT JOIN roster r ON r.peer_pubkey_hex = w.device
         WHERE (?2 OR w.deadline_ms <= ?1) AND w.terminal_receipt = 1
         AND COALESCE(r.roster_version, 0) = w.roster_version
         AND NOT EXISTS (SELECT 1 FROM rdv_tombstones t WHERE t.x25519_pubkey_hex = w.device)",
        rusqlite::params![sql_integer(now)?, restarting, sql_integer(now.saturating_add(1000 * wire::RECEIPT_LIFETIME_S))?],
    )?;
    Ok(tx.execute(
        "DELETE FROM remote_pair_windows WHERE ?2 OR deadline_ms <= ?1",
        rusqlite::params![sql_integer(now)?, restarting],
    )? != 0)
}

impl FedStore {
    pub fn remote_pair_was_granted(&self, window: wire::Window) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM remote_pair_receipts WHERE window_id = ?1 AND generation = ?2 AND pairing_id IS NOT NULL)
                OR EXISTS(SELECT 1 FROM remote_pair_profile_commits WHERE window_id = ?1 AND generation = ?2)",
            rusqlite::params![window.id, sql_integer(window.generation.get())?], |row| row.get(0),
        ))
    }
    pub fn remote_pair_recover(&self) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            // No connection can still own a pre-restart window; the hourly
            // charge and previously earned receipts outlive the connection.
            reap_dead(tx, fed_core::time::now_ms(), true).map(|_| ())
        })
    }

    pub fn remote_pair_open(
        &self,
        request: RemotePairOpen<'_>,
    ) -> Result<Result<RemotePairWindow, wire::OpenRefusal>, StoreError> {
        // Retiring rows is best effort here. A failed reap must not keep the
        // expired owner's unique slot occupied.
        if let Err(error) = with_maybe_write_transaction(self, |tx| {
            let changed = reap_dead(tx, fed_core::time::now_ms(), false)?;
            Ok(((), changed))
        }) {
            tracing::warn!(target: "store", %error, "remote pairing expired-row reap failed");
        }
        with_write_transaction(self, |tx| {
            let now = fed_core::time::now_ms();
            tx.execute(
                "UPDATE remote_pair_windows SET dead = 1 WHERE deadline_ms <= ?1 AND dead = 0",
                [sql_integer(now)?],
            )?;
            if let Err(code) = allow_confirmer(
                tx,
                request.confirmer,
                request.confirmer_generation,
                request.class,
                request.device,
            )? {
                return Ok(Err(refusal(code)));
            }
            let Some(device) =
                registered_device(tx, request.device)?.filter(|device| device.key != request.own)
            else {
                return Ok(Err(refusal(RefusalCode::NotAccountDevice)));
            };
            if device.class != Some(request.class) {
                return Ok(Err(refusal(RefusalCode::ClassNotAllowed)));
            }
            let profile = request.profile;
            let confirmer_hex = request.confirmer.to_hex();
            let device_hex = request.device.to_hex();
            let busy: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_pair_windows WHERE (confirmer = ?1 OR device = ?2)
                  AND dead = 0 AND deadline_ms > ?3)",
                rusqlite::params![confirmer_hex, device_hex, sql_integer(now)?], |row| row.get(0),
            )?;
            if busy {
                return Ok(Err(refusal(RefusalCode::Busy)));
            }
            let rate_window_ms = u64::from(wire::OPEN_RATE_WINDOW_S) * 1000;
            tx.execute(
                "DELETE FROM remote_pair_opens WHERE opened_ms <= ?1",
                [sql_integer(now.saturating_sub(rate_window_ms))?],
            )?;
            tx.execute(
                "DELETE FROM remote_pair_receipts WHERE expires_ms <= ?1",
                [sql_integer(now)?],
            )?;
            let (count, earliest): (usize, Option<u64>) = tx.query_row(
                "SELECT COUNT(*), MIN(opened_ms) FROM remote_pair_opens WHERE confirmer = ?1",
                [&confirmer_hex],
                |row| Ok((sql_unsigned(row, 0)?, sql_optional_unsigned(row, 1)?)),
            )?;
            if count >= wire::OPENS_PER_HOUR {
                let retry = earliest
                    .unwrap_or(now)
                    .saturating_add(rate_window_ms)
                    .saturating_sub(now)
                    .div_ceil(1000)
                    .clamp(1, u64::from(wire::OPEN_RATE_WINDOW_S))
                    as u16;
                return Ok(Err(wire::OpenRefusal::HourlyLimit(
                    wire::RetryAfter::new(retry).map_err(|_| rusqlite::Error::InvalidQuery)?,
                )));
            }
            let roster = super::roster::roster_entry_conn(tx, &device_hex)?;
            let roster_version = roster.as_ref().map_or(0, |row| row.roster_version);
            let lineage = tx.query_row(
                "SELECT reenrollment_enrollment_id FROM rdv_supersession WHERE peer_pubkey_hex = ?1",
                [&device_hex], |row| row.get(0),
            ).optional()?;
            let deadline_ms = now + wire::WINDOW_LIFETIME_S * 1000;
            tx.execute(
                "INSERT INTO remote_pair_windows (window_id, confirmer, confirmer_generation, session_id,
                        device, enrollment_id, roster_version, class, profile, profile_digest, opened_ms, deadline_ms)
                  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                rusqlite::params![request.id, confirmer_hex, sql_integer(request.confirmer_generation)?, request.session_id,
                    device_hex, device.enrollment_id, sql_integer(roster_version)?,
                     request.class.as_str(), profile.as_ref().map(|p| p.name.as_str()),
                     profile.as_ref().map(|p| p.digest), sql_integer(now)?, sql_integer(deadline_ms)?],
            )?;
            let generation = tx
                .last_insert_rowid()
                .try_into()
                .ok()
                .and_then(NonZeroU64::new)
                .ok_or(rusqlite::Error::InvalidQuery)?;
            tx.execute(
                "INSERT INTO remote_pair_opens VALUES (?1, ?2, ?3)",
                rusqlite::params![
                    confirmer_hex,
                    sql_integer(generation.get())?,
                    sql_integer(now)?
                ],
            )?;
            Ok(Ok(RemotePairWindow {
                wire: wire::Window {
                    id: request.id,
                    generation,
                },
                confirmer: request.confirmer,
                confirmer_generation: request.confirmer_generation,
                session_id: request.session_id.to_owned(),
                device,
                class: request.class,
                profile,
                deadline_ms,
                lineage,
                roster_version,
            }))
        })
    }

    pub fn remote_pair_claim(&self, window: wire::Window, owner: &str) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute(
                "UPDATE remote_pair_windows SET owner = ?3 WHERE window_id = ?1 AND generation = ?2
                  AND owner IS NULL AND dead = 0 AND deadline_ms > ?4",
                rusqlite::params![
                    window.id,
                    sql_integer(window.generation.get())?,
                    owner,
                    sql_integer(fed_core::time::now_ms())?
                ],
            )? == 1)
        })
    }

    pub fn remote_pair_consume(
        &self,
        window: wire::Window,
        owner: &str,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute(
                "UPDATE remote_pair_windows SET consumed = 1 WHERE window_id = ?1 AND generation = ?2
                  AND owner = ?3 AND consumed = 0 AND dead = 0 AND deadline_ms > ?4",
                rusqlite::params![window.id, sql_integer(window.generation.get())?, owner, sql_integer(fed_core::time::now_ms())?],
            )? == 1)
        })
    }

    pub fn remote_pair_record_transcript(
        &self,
        attempt: wire::Attempt,
        owner: &str,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute("UPDATE remote_pair_windows SET transcript = ?4 WHERE window_id = ?1 AND generation = ?2
                AND owner = ?3 AND consumed = 1 AND transcript IS NULL AND dead = 0 AND deadline_ms > ?5",
                rusqlite::params![attempt.window.id, sql_integer(attempt.window.generation.get())?, owner,
                    attempt.transcript_hash, sql_integer(fed_core::time::now_ms())?])? == 1)
        })
    }

    pub fn remote_pair_mark_crossed(&self, window: wire::Window) -> Result<(), StoreError> {
        with_write_transaction(self, |tx| {
            tx.execute("UPDATE remote_pair_windows SET crossed = 1 WHERE window_id = ?1 AND generation = ?2 AND dead = 0",
                rusqlite::params![window.id, sql_integer(window.generation.get())?])?;
            Ok(())
        })
    }

    pub fn remote_pair_mark_dead(
        &self,
        window: wire::Window,
        save_receipt: bool,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            Ok(tx.execute("UPDATE remote_pair_windows SET dead = 1, terminal_receipt = ?3 WHERE window_id = ?1 AND generation = ?2",
                rusqlite::params![window.id, sql_integer(window.generation.get())?, save_receipt])? == 1)
        })
    }

    pub fn remote_pair_end(
        &self,
        window: &RemotePairWindow,
        cause: &str,
        save_receipt: bool,
    ) -> Result<bool, StoreError> {
        with_write_transaction(self, |tx| {
            let now = fed_core::time::now_ms();
            let removed = tx
                .query_row(
                    "DELETE FROM remote_pair_windows WHERE window_id = ?1 AND generation = ?2
                 RETURNING transcript, crossed",
                    rusqlite::params![window.wire.id, sql_integer(window.wire.generation.get())?],
                    |row| Ok((row.get::<_, Option<wire::Hash>>(0)?, row.get::<_, bool>(1)?)),
                )
                .optional()?;
            let Some((transcript, crossed)) = removed else {
                return Ok(false);
            };
            let refund = crossed && transcript.is_none();
            if refund {
                tx.execute(
                    "DELETE FROM remote_pair_opens WHERE confirmer = ?1 AND generation = ?2",
                    rusqlite::params![
                        window.confirmer.to_hex(),
                        sql_integer(window.wire.generation.get())?
                    ],
                )?;
            }
            audit(tx, window, cause, refund, false, now)?;
            let current = super::roster::roster_entry_conn(tx, &window.device.key.to_hex())?
                .map_or(0, |row| row.roster_version);
            if save_receipt
                && current == window.roster_version
                && !rdv_is_tombstoned_conn(tx, &window.device.key.to_hex())?
            {
                receipt(tx, window, transcript.as_ref(), None, now)?;
            }
            Ok(true)
        })
    }

    pub fn remote_pair_has_receipt(&self, device: PublicKey) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM remote_pair_receipts WHERE device = ?1 AND expires_ms > ?2)
             AND NOT EXISTS(SELECT 1 FROM remote_pair_profile_commits WHERE device = ?1)",
            rusqlite::params![device.to_hex(), sql_integer(fed_core::time::now_ms())?], |row| row.get(0),
        )
        })
    }

    pub fn remote_pair_any_receipt(&self) -> Result<bool, StoreError> {
        self.store.with_conn(|conn| {
            conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_pair_receipts WHERE expires_ms > ?1)",
                [sql_integer(fed_core::time::now_ms())?],
                |row| row.get(0),
            )
        })
    }

    pub fn remote_pair_profile(
        &self,
        class: Class,
    ) -> Result<Option<RemotePairProfile>, StoreError> {
        self.store
            .with_conn(|conn| remote_pair_profile_conn(conn, class))
    }

    pub fn remote_pair_status(
        &self,
        device: PublicKey,
        attempt: wire::Attempt,
        own: PublicKey,
    ) -> Result<wire::Outcome, StoreError> {
        self.store.with_conn(|conn| {
            let current: bool = conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_pair_receipts p JOIN roster r ON r.peer_pubkey_hex = p.device
                    WHERE p.device = ?1 AND p.window_id = ?2 AND p.generation = ?3 AND p.transcript = ?4
                        AND p.expires_ms > ?5 AND p.pairing_id = ?6 || ':' || r.ceremony_counter
                        AND NOT EXISTS(SELECT 1 FROM remote_pair_profile_commits pending WHERE pending.device = p.device))",
                rusqlite::params![device.to_hex(), attempt.window.id, sql_integer(attempt.window.generation.get())?,
                    attempt.transcript_hash, sql_integer(fed_core::time::now_ms())?, self.incarnation()], |row| row.get(0),
            )?;
            Ok(if current { wire::Outcome::Granted {target_key: *own.as_bytes(), machine_id: None} } else { wire::Outcome::NotGranted })
        })
    }

    pub fn remote_pair_grant(
        &self,
        grant: RemotePairGrant<'_>,
    ) -> Result<Result<(), RefusalCode>, StoreError> {
        let _vault_fence = self
            .remote_vault_fence
            .lock()
            .map_err(|_| StoreError::Backend("remote pairing vault fence unavailable".into()))?;
        let window = grant.window;
        let peer_hex = window.device.key.to_hex();
        let mut journal = lock_roster_retirement_journal(self.data_dir())?;
        // Held until the grant is saved, so that of two apps added at the same
        // moment only one starts without the hold.
        let mut first_apps = self.first_apps.lock();
        let mut without_hold = false;
        #[cfg(any(test, feature = "fault-hooks"))]
        let _busy_probe = GrantBusyProbe::arm(self.remote_pair_grant_busy.lock().unwrap().take());
        let outcome = with_maybe_hello_pairing_transaction(self, |tx| {
            let now = fed_core::time::now_ms();
            let live = || {
                !grant.cancelled.is_cancelled()
                    && !grant.control_ended.is_cancelled()
                    && fed_core::time::now_ms() < window.deadline_ms
            };
            let owned: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM remote_pair_windows WHERE window_id = ?1 AND generation = ?2
                  AND owner = ?3 AND consumed = 1 AND deadline_ms > ?4 AND transcript = ?5
                  AND session_id = ?6 AND dead = 0)",
                  rusqlite::params![window.wire.id, sql_integer(window.wire.generation.get())?, grant.owner, sql_integer(now)?, grant.transcript, grant.session_id],
                |row| row.get(0),
            )?;
            if !owned || grant.session_id != window.session_id || !live() {
                return Ok((Err(RefusalCode::Expired), false));
            }
            let allowed_without_hold = match allow_confirmer(
                tx,
                window.confirmer,
                window.confirmer_generation,
                window.class,
                window.device.key,
            )? {
                Ok(without_hold) => without_hold,
                Err(refusal) => return Ok((Err(refusal), false)),
            };
            let Some(device) = registered_device(tx, grant.authenticated_key)?.filter(|device| {
                device.key == window.device.key
                    && device.enrollment_id == window.device.enrollment_id
            }) else {
                return Ok((Err(RefusalCode::NotAccountDevice), false));
            };
            let stored_profile = grant
                .stored_device
                .map(|_| remote_pair_profile_conn(tx, window.class))
                .transpose()?
                .flatten();
            let profile = if grant.stored_device.is_some() {
                stored_profile.as_ref()
            } else {
                grant.profile
            };
            if device.class != Some(window.class) || profile != window.profile.as_ref() {
                return Ok((Err(RefusalCode::ClassNotAllowed), false));
            }
            let ended = super::cpair::device_pairing_ended_by_rejoin(tx, device.key)?;
            let kept = if !ended && super::rendezvous::is_paired_now(tx, &peer_hex)? {
                Some(super::device_access::KeptAccess::read(
                    tx,
                    &peer_hex,
                    self.incarnation(),
                )?)
            } else {
                None
            };
            without_hold = allowed_without_hold || starts_without_hold(&first_apps, window);
            let Some(generation) = write_approved_remote_device_tx(
                tx,
                &mut journal,
                self.data_dir(),
                ApprovedRemoteDevice {
                    device: device.key,
                    class: window.class,
                    lineage: window.lineage.as_deref(),
                    roster_version: window.roster_version,
                    ended,
                    stored_device: grant.stored_device,
                    group: match kept.as_ref().and_then(|kept| kept.group.clone()) {
                        Some(group) => group,
                        None => window.profile.as_ref().map(|profile| profile.name.clone()),
                    },
                    proof: super::android_proof::PhoneProof::from_kinds(
                        grant.attestation,
                        grant.android_proof,
                    ),
                    confirmer: window.confirmer,
                    without_hold,
                    now,
                },
            )?
            else {
                return Ok((Err(RefusalCode::NotAccountDevice), false));
            };
            audit(tx, window, "granted", false, without_hold, now)?;
            let pairing = pairing_id(self.incarnation(), generation);
            if let Some(kept) = &kept {
                kept.write_choices(tx, &peer_hex, &pairing)?;
            }
            receipt(tx, window, Some(grant.transcript), Some(&pairing), now)?;
            tx.execute(
                "DELETE FROM remote_pair_windows WHERE generation = ?1",
                [sql_integer(window.wire.generation.get())?],
            )?;
            // The grant takes effect at this final check, while the writer
            // and every other grant lock are still held.
            Ok(if live() {
                (Ok(()), true)
            } else {
                (Err(RefusalCode::Expired), false)
            })
        })?;
        if outcome.is_ok() {
            // The first app that is saved uses the permission up, whether or
            // not it still counted.
            if window.class == Class::App {
                first_apps.remove(&window.confirmer);
            }
            if without_hold {
                tracing::info!(target: "store", peer_id = %window.device.key.fingerprint(),
                    confirmer = %window.confirmer.fingerprint(),
                    "added a desktop app without a vault hold: the pairing with the computer that added it allowed that");
            }
            if let Err(error) = pairing_roster_repair(
                &mut journal,
                self.data_dir(),
                &peer_hex,
                fed_core::time::now_ms(),
            ) {
                tracing::warn!(target: "store", %error,
                    "remote pairing committed; roster retirement journal repair failed");
            }
            self.management_signals.pairing_changed();
            self.management_signals.join_ack_outbox_changed();
            if grant.stored_device.is_some() {
                self.management_signals.notify_device_configuration();
            }
        }
        Ok(outcome)
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
thread_local! {
    static GRANT_BUSY: std::cell::RefCell<Option<tokio::sync::oneshot::Sender<()>>> = const { std::cell::RefCell::new(None) };
}

#[cfg(any(test, feature = "fault-hooks"))]
struct GrantBusyProbe;

#[cfg(any(test, feature = "fault-hooks"))]
impl GrantBusyProbe {
    fn arm(probe: Option<tokio::sync::oneshot::Sender<()>>) -> Self {
        GRANT_BUSY.with(|slot| slot.replace(probe));
        Self
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
impl Drop for GrantBusyProbe {
    fn drop(&mut self) {
        GRANT_BUSY.with(|slot| slot.take());
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
struct BusyHandlerReset<'a>(&'a rusqlite::Connection);

#[cfg(any(test, feature = "fault-hooks"))]
impl Drop for BusyHandlerReset<'_> {
    fn drop(&mut self) {
        self.0
            .busy_timeout(std::time::Duration::from_secs(5))
            .unwrap();
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
pub(super) fn with_grant_busy_probe<T>(
    conn: &mut rusqlite::Connection,
    run: impl FnOnce(&rusqlite::Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    if !GRANT_BUSY.with(|slot| slot.borrow().is_some()) {
        return run(conn);
    }
    conn.busy_handler(Some(|tries| {
        if let Some(probe) = GRANT_BUSY.with(|slot| slot.take()) {
            let _ = probe.send(());
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        tries < 1000
    }))?;
    let _reset = BusyHandlerReset(conn);
    run(conn)
}

pub struct RemotePairGrant<'a> {
    pub window: &'a RemotePairWindow,
    pub owner: &'a str,
    pub authenticated_key: PublicKey,
    pub profile: Option<&'a RemotePairProfile>,
    pub transcript: &'a wire::Hash,
    pub attestation: Option<&'a fed_core::app_attest::AttestedKey>,
    pub android_proof: Option<&'a crate::android_proof::CheckedProof>,
    pub cancelled: &'a tokio_util::sync::CancellationToken,
    pub control_ended: &'a tokio_util::sync::CancellationToken,
    pub session_id: &'a str,
    pub stored_device: Option<(PublicKey, &'a str)>,
}

#[cfg(any(test, feature = "fault-hooks"))]
#[path = "remote_pair_fixture.rs"]
pub mod fixture;
#[cfg(test)]
#[path = "remote_pair_tests.rs"]
mod tests;

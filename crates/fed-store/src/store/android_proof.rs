use super::*;
use crate::android_proof::{CheckedProof, KeyList, ProofState};
use fed_core::{app_attest::AttestedKey, pairing::ANDROID_PROOF_FORMAT};

/// The proof that a pairing or an attest-only window records for a phone.
#[derive(Clone, Copy)]
pub(super) enum PhoneProof<'a> {
    Absent,
    AppAttest(&'a AttestedKey),
    Android(&'a CheckedProof),
}

impl<'a> PhoneProof<'a> {
    /// A window holds one proof at most, because only the first one counts.
    pub(super) fn from_kinds(
        app_attest: Option<&'a AttestedKey>,
        android: Option<&'a CheckedProof>,
    ) -> Self {
        match (app_attest, android) {
            (Some(key), None) => Self::AppAttest(key),
            (None, Some(proof)) => Self::Android(proof),
            _ => Self::Absent,
        }
    }
}

/// What the store holds of a phone's Android proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredProof {
    pub state: ProofState,
    /// The attested key while the roster row has it: in the states `accepted`
    /// and `withdrawn`.
    pub(crate) public_key: Option<[u8; 65]>,
    pub(crate) received_ms: u64,
}

/// A phone whose stored state a newer copy of the list, or time, changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofChange {
    pub(crate) peer: PublicKey,
    pub(crate) state: ProofState,
}

/// What the task that keeps the list has to do.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ListUpkeep {
    pub(crate) changes: Vec<ProofChange>,
    /// Whether a paired phone's state still depends on the list.
    pub(crate) needed: bool,
    /// How long the stored copy is fresh; zero without one.
    pub(crate) fresh_for: std::time::Duration,
    /// Phones whose approval key has a certificate of its own on the list.
    pub(crate) listed_keys: Vec<PublicKey>,
    /// Phones whose second key has one, with the pairing that it belongs to.
    pub(crate) listed_taps: Vec<(PublicKey, String)>,
}

impl ListUpkeep {
    fn writes_nothing(&self) -> bool {
        self.changes.is_empty() && self.listed_keys.is_empty() && self.listed_taps.is_empty()
    }
}

fn invalid<E>(_: E) -> rusqlite::Error {
    rusqlite::Error::InvalidQuery
}

/// Make `proof` the phone's only one, and take the approval key from a phone
/// that has no accepted proof with it. Runs inside the transaction that grants
/// trust or closes the attest-only window. Returns the Android proof's state,
/// judged against the list that is stored now: a newer copy may have come
/// between the check and the person's confirmation. `None` means no such row.
pub(super) fn record_proof_conn(
    tx: &rusqlite::Transaction<'_>,
    peer: PublicKey,
    proof: PhoneProof<'_>,
    now: u64,
) -> rusqlite::Result<Option<Option<ProofState>>> {
    let recorded = replace_proof_conn(tx, peer, proof, now)?;
    super::consent_key::drop_unproven_key(tx, peer, sql_integer(now)?)?;
    Ok(recorded)
}

fn replace_proof_conn(
    conn: &rusqlite::Connection,
    peer: PublicKey,
    proof: PhoneProof<'_>,
    now: u64,
) -> rusqlite::Result<Option<Option<ProofState>>> {
    let PhoneProof::Android(proof) = proof else {
        let key = match proof {
            PhoneProof::AppAttest(key) => Some(key),
            _ => None,
        };
        return Ok(roster::roster_set_attestation_conn(conn, peer, key)?.then_some(None));
    };
    if !roster::roster_set_attestation_conn(conn, peer, None)? {
        return Ok(None);
    }
    let list = key_list_conn(conn)?;
    let state = proof.judge(list.as_ref(), now);
    conn.execute(
        "INSERT INTO android_proofs
             (peer_pubkey_hex, public_key, serials, received_ms, state, reason)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        rusqlite::params![
            peer.to_hex(),
            proof.public_key.as_ref().map(<[u8; 65]>::as_slice),
            serde_json::to_string(&proof.serials).map_err(invalid)?,
            sql_integer(proof.received_ms)?,
            state.name(),
            state.reason(),
        ],
    )?;
    publish_state_conn(conn, &peer.to_hex(), state)?;
    Ok(Some(Some(state)))
}

/// Bring the roster row in line with the state in `android_proofs`: the key and
/// its kind for an accepted or withdrawn proof, `production` only for an
/// accepted one.
fn publish_state_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
    state: ProofState,
) -> rusqlite::Result<()> {
    let (key, build_class) = match state {
        ProofState::Accepted => (true, Some("production")),
        ProofState::Withdrawn => (true, None),
        ProofState::Waiting | ProofState::Refused(_) | ProofState::WaitedTooLong => (false, None),
    };
    conn.execute(
        "UPDATE roster SET attest_counter = NULL, build_class = ?3,
             attest_format = CASE WHEN ?2 THEN ?4 END,
             attest_public_key = CASE WHEN ?2 THEN
                 (SELECT public_key FROM android_proofs WHERE peer_pubkey_hex = ?1) END
         WHERE peer_pubkey_hex = ?1",
        rusqlite::params![peer_hex, key, build_class, ANDROID_PROOF_FORMAT],
    )?;
    Ok(())
}

pub(super) fn delete_proof_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<()> {
    conn.execute(
        "DELETE FROM android_proofs WHERE peer_pubkey_hex = ?1",
        [peer_hex],
    )?;
    Ok(())
}

pub(super) fn stored_proof_conn(
    conn: &rusqlite::Connection,
    peer_hex: &str,
) -> rusqlite::Result<Option<StoredProof>> {
    conn.prepare_cached(
        "SELECT p.state, p.reason, p.received_ms,
                CASE WHEN r.attest_format = ?2 AND r.attest_public_key = p.public_key
                     THEN p.public_key END
         FROM android_proofs p JOIN roster r ON r.peer_pubkey_hex = p.peer_pubkey_hex
         WHERE p.peer_pubkey_hex = ?1",
    )?
    .query_row([peer_hex, ANDROID_PROOF_FORMAT], |row| {
        Ok(StoredProof {
            state: read_state(row, 0, 1)?,
            received_ms: sql_unsigned(row, 2)?,
            public_key: row
                .get::<_, Option<Vec<u8>>>(3)?
                .map(|key| key.try_into().map_err(invalid))
                .transpose()?,
        })
    })
    .optional()
}

fn read_state(row: &rusqlite::Row<'_>, name: usize, reason: usize) -> rusqlite::Result<ProofState> {
    let (name, reason): (String, Option<String>) = (row.get(name)?, row.get(reason)?);
    ProofState::parse(&name, reason.as_deref()).ok_or(rusqlite::Error::InvalidQuery)
}

pub(super) fn key_list_conn(conn: &rusqlite::Connection) -> rusqlite::Result<Option<KeyList>> {
    let stored = conn
        .query_row(
            "SELECT fetched_ms, list FROM android_key_list WHERE singleton = 1",
            [],
            |row| Ok((sql_unsigned(row, 0)?, row.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    // A copy that can't be read any more is no copy: the next fetch replaces it.
    Ok(stored.and_then(|(fetched_ms, json)| KeyList::parse(fetched_ms, &json).ok()))
}

/// Judge every undecided or accepted row and every approval key with
/// certificates again. A row that the list doesn't concern any more is never
/// touched, so nothing comes back by itself.
fn judge_all_conn(
    conn: &rusqlite::Connection,
    list: Option<&KeyList>,
    now: u64,
    list_failed: bool,
) -> rusqlite::Result<ListUpkeep> {
    let mut statement = conn.prepare_cached(
        "SELECT peer_pubkey_hex, serials, received_ms, state, reason FROM android_proofs
             WHERE state IN ('accepted', 'waiting') ORDER BY peer_pubkey_hex",
    )?;
    // A row that can't be understood is skipped below. If the reading itself fails,
    // nothing is judged, because the rows after it would seem not to exist.
    let rows = statement.query_map([], |row| {
        let fields = || -> rusqlite::Result<_> {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                sql_unsigned(row, 2)?,
                read_state(row, 3, 4)?,
            ))
        };
        Ok(fields())
    })?;
    let mut upkeep = ListUpkeep {
        fresh_for: list.map_or_else(Default::default, |list| list.fresh_for(now)),
        ..ListUpkeep::default()
    };
    for row in rows {
        let parsed = row?.and_then(|(peer_hex, serials, received_ms, old)| {
            Ok((
                PublicKey::from_hex(&peer_hex).map_err(invalid)?,
                serde_json::from_str::<Vec<String>>(&serials).map_err(invalid)?,
                received_ms,
                old,
            ))
        });
        let Ok((peer, serials, received_ms, old)) = parsed else {
            tracing::warn!(target: "store", "could not read an Android proof; leaving it unchanged");
            continue;
        };
        let state = old.judge(&serials, received_ms, list, now, list_failed);
        upkeep.needed |= matches!(state, ProofState::Accepted | ProofState::Waiting);
        if state != old {
            upkeep.changes.push(ProofChange { peer, state });
        }
    }
    if let Some(list) = list {
        upkeep.listed_keys = super::consent_key::listed_android_keys_conn(conn, list)?;
        upkeep.listed_taps = super::tap_key::listed_android_taps_conn(conn, list)?;
    }
    Ok(upkeep)
}

/// The keys that a write took from Android phones.
#[derive(Default)]
struct LostKeys {
    approval: Vec<LostApprovalKey>,
    /// Phones that lost their second key alone.
    taps: Vec<PublicKey>,
}

fn write_changes_conn(
    tx: &rusqlite::Transaction<'_>,
    upkeep: &ListUpkeep,
    now: u64,
) -> rusqlite::Result<LostKeys> {
    let now = sql_integer(now)?;
    let mut lost = LostKeys::default();
    for change in &upkeep.changes {
        let peer_hex = change.peer.to_hex();
        tx.execute(
            "UPDATE android_proofs SET state = ?2, reason = ?3 WHERE peer_pubkey_hex = ?1",
            rusqlite::params![peer_hex, change.state.name(), change.state.reason()],
        )?;
        publish_state_conn(tx, &peer_hex, change.state)?;
        lost.approval
            .extend(super::consent_key::drop_unproven_key(tx, change.peer, now)?);
    }
    for peer in &upkeep.listed_keys {
        lost.approval
            .extend(super::consent_key::drop_listed_key(tx, *peer, now)?);
    }
    for (peer, pairing) in &upkeep.listed_taps {
        if super::tap_key::drop_listed_tap(tx, *peer, pairing, now)? {
            lost.taps.push(*peer);
        }
    }
    Ok(lost)
}

impl FedStore {
    pub fn android_proof(&self, peer: PublicKey) -> Result<Option<StoredProof>, StoreError> {
        self.store
            .with_conn(|conn| stored_proof_conn(conn, &peer.to_hex()))
    }

    pub(crate) fn android_key_list(&self) -> Result<Option<KeyList>, StoreError> {
        self.store.with_conn(key_list_conn)
    }

    /// Stage the checked proof of the current pending window. The operator's
    /// prompt reads the same row, and the grant records it with the trust.
    pub fn qr_record_android_proof(
        &self,
        id: i64,
        proof: &CheckedProof,
        now: u64,
    ) -> Result<bool, StoreError> {
        let staged = serde_json::to_string(proof)
            .map_err(|error| StoreError::Backend(format!("encode a checked proof: {error}")))?;
        self.store.with_conn(|conn| {
            conn.execute(
                "UPDATE qr_pairing_windows SET android_proof = ?2
                 WHERE id = ?1 AND state = 'pending' AND device_class = 'phone'
                 AND claimed_at_ms + ?3 > ?4
                 AND attest_public_key IS NULL AND android_proof IS NULL",
                rusqlite::params![id, staged, sql_integer(QR_PENDING_MS)?, sql_integer(now)?],
            )
            .map(|changed| changed == 1)
        })
    }

    /// Store a new copy of the list and judge every phone by it, in one
    /// transaction. The caller closes the sessions of the changed phones after
    /// this returns.
    pub(crate) fn android_install_list(
        &self,
        json: &[u8],
        now: u64,
    ) -> Result<Vec<ProofChange>, StoreError> {
        let list = KeyList::parse(now, json)
            .map_err(|error| StoreError::Backend(format!("Google's key list: {error}")))?;
        let (changes, lost) = with_write_transaction(self, |tx| {
            tx.execute(
                "INSERT INTO android_key_list (singleton, fetched_ms, list) VALUES (1, ?1, ?2)
                 ON CONFLICT(singleton) DO UPDATE SET
                 fetched_ms = excluded.fetched_ms, list = excluded.list",
                rusqlite::params![sql_integer(now)?, json],
            )?;
            let upkeep = judge_all_conn(tx, Some(&list), now, false)?;
            let lost = write_changes_conn(tx, &upkeep, now)?;
            Ok((upkeep.changes, lost))
        })?;
        self.android_states_changed(&changes, &lost);
        Ok(changes)
    }

    /// Judge the rows by the stored copy and the time alone. It writes only when
    /// something changed.
    pub(crate) fn android_upkeep(
        &self,
        now: u64,
        list_failed: bool,
    ) -> Result<ListUpkeep, StoreError> {
        let read = |conn: &rusqlite::Connection| {
            // Most computers have no Android phone and stop at this row.
            if !conn.query_row(
                "SELECT EXISTS(SELECT 1 FROM android_proofs
                 WHERE state IN ('accepted', 'waiting'))",
                [],
                |row| row.get::<_, bool>(0),
            )? {
                return Ok(ListUpkeep::default());
            }
            judge_all_conn(conn, key_list_conn(conn)?.as_ref(), now, list_failed)
        };
        let upkeep = self.store.with_conn(|conn| read(conn))?;
        if upkeep.writes_nothing() {
            return Ok(upkeep);
        }
        // Read again under the write lock: a pairing may have come between.
        let (upkeep, lost) = with_write_transaction(self, |tx| {
            let upkeep = read(tx)?;
            let lost = write_changes_conn(tx, &upkeep, now)?;
            Ok((upkeep, lost))
        })?;
        self.android_states_changed(&upkeep.changes, &lost);
        Ok(upkeep)
    }

    fn android_states_changed(&self, changes: &[ProofChange], lost: &LostKeys) {
        for key in &lost.approval {
            self.management_signals.android_proofs().key_lost(key);
        }
        for peer in &lost.taps {
            tracing::info!(target: "store", peer_id = %peer.fingerprint(),
                "removed the second key of an Android phone because Google withdrew one of its certificates");
        }
        if !changes.is_empty() || !lost.approval.is_empty() || !lost.taps.is_empty() {
            self.management_signals.pairing_changed();
        }
    }
}

#[cfg(any(test, feature = "fault-hooks"))]
impl FedStore {
    /// Give a paired phone a checked proof, as a grant does.
    pub fn android_record_for_test(&self, peer: PublicKey, proof: &CheckedProof) -> ProofState {
        with_write_transaction(self, |tx| {
            record_proof_conn(tx, peer, PhoneProof::Android(proof), now_unix_ms())
        })
        .unwrap()
        .expect("the phone has a roster row")
        .expect("an Android proof has a state")
    }

    /// A new list, as the upkeep stores it. The changed phones' sessions stay open.
    pub fn android_install_list_for_test(
        &self,
        json: &[u8],
        now: u64,
    ) -> Result<Vec<ProofChange>, StoreError> {
        self.android_install_list(json, now)
    }

    /// A list as it was at another time.
    pub fn android_put_list_for_test(&self, fetched_ms: u64, serials: &[&str]) {
        let entries: serde_json::Map<_, _> = serials
            .iter()
            .map(|serial| {
                (
                    (*serial).to_owned(),
                    serde_json::json!({"status": "REVOKED"}),
                )
            })
            .collect();
        let json = serde_json::json!({ "entries": entries }).to_string();
        self.store
            .with_conn(|conn| {
                conn.execute(
                    "INSERT OR REPLACE INTO android_key_list VALUES (1, ?1, ?2)",
                    rusqlite::params![sql_integer(fetched_ms)?, json.as_bytes()],
                )
            })
            .unwrap();
    }
}

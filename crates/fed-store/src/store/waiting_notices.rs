//! Notices to the person of this computer that Agent Coordination hasn't taken yet.
//! They are kept here so that they outlive a restart of either program.

use super::enrollment::{read_field, write_fields};
use super::*;
use serde_json::Value;

/// Kept in the enrollment state table: the waiting notices, the oldest first, each as
/// the parameters of `notice.post`.
pub(super) const WAITING_NOTICES: &str = "waiting_notices";

/// More than this many wait only if Agent Coordination was away for very long. The
/// person then hears of the latest ones.
const MAX_WAITING: usize = 50;

fn read(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<Value>> {
    Ok(match read_field(conn, WAITING_NOTICES)? {
        Some(Value::Array(notices)) => notices,
        _ => Vec::new(),
    })
}

fn write(conn: &rusqlite::Connection, notices: Vec<Value>) -> rusqlite::Result<()> {
    if notices.is_empty() {
        conn.execute(
            "DELETE FROM fed_enrollment_state WHERE name = ?1",
            [WAITING_NOTICES],
        )?;
        return Ok(());
    }
    write_fields(conn, &[(WAITING_NOTICES, notices.into())])
}

pub(super) fn keep_notice_tx(tx: &rusqlite::Connection, notice: &Value) -> rusqlite::Result<usize> {
    let mut notices = read(tx)?;
    notices.retain(|kept| kept["key"] != notice["key"]);
    notices.push(notice.clone());
    let dropped = notices.len().saturating_sub(MAX_WAITING);
    notices.drain(..dropped);
    write(tx, notices)?;
    Ok(dropped)
}

impl FedStore {
    /// Keep a notice until it was taken. One with the same `key` is replaced, as Agent
    /// Coordination replaces it, too.
    pub fn keep_notice(&self, notice: &Value) -> Result<(), StoreError> {
        let dropped = with_write_transaction(self, |tx| keep_notice_tx(tx, notice))?;
        if dropped != 0 {
            tracing::warn!(target: "store", dropped,
                "too many notices to the person wait for Agent Coordination; the oldest was dropped");
        }
        Ok(())
    }

    pub fn waiting_notices(&self) -> Result<Vec<Value>, StoreError> {
        self.store.with_conn(read)
    }

    /// Forget a notice that was taken. A newer one with the same `key` stays.
    pub fn forget_notice(&self, notice: &Value) -> Result<(), StoreError> {
        with_maybe_write_transaction(self, |tx| {
            let mut notices = read(tx)?;
            let before = notices.len();
            notices.retain(|kept| kept != notice);
            let changed = notices.len() != before;
            if changed {
                write(tx, notices)?;
            }
            Ok(((), changed))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_notice_waits_until_it_was_taken_and_the_oldest_goes_first() {
        let fixture = crate::fixture::Fixture::new();
        let store = &fixture.store;
        let notice = |key: usize, title: &str| json!({"title": title, "key": key.to_string()});
        assert!(store.waiting_notices().unwrap().is_empty());

        store.keep_notice(&notice(0, "old")).unwrap();
        store.keep_notice(&notice(0, "new")).unwrap();
        // The first one was on its way when the second replaced it.
        store.forget_notice(&notice(0, "old")).unwrap();
        assert_eq!(store.waiting_notices().unwrap(), [notice(0, "new")]);
        store.forget_notice(&notice(0, "new")).unwrap();
        assert!(store.waiting_notices().unwrap().is_empty());
        assert!(store.enrollment_field(WAITING_NOTICES).unwrap().is_none());

        for key in 0..=MAX_WAITING {
            store.keep_notice(&notice(key, "many")).unwrap();
        }
        let waiting = store.waiting_notices().unwrap();
        assert_eq!(waiting.len(), MAX_WAITING);
        assert_eq!(waiting[0], notice(1, "many"));
    }
}

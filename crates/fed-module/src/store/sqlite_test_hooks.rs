use rusqlite::{
    hooks::{AuthContext, Authorization},
    Connection, Result,
};

#[allow(unsafe_code)]
fn register(conn: &Connection, install: impl FnOnce(&mut Connection) -> Result<()>) -> Result<()> {
    // SAFETY: Callers hold the managed writer's mutex for this registration.
    // The new wrapper borrows the live handle and cannot escape this function.
    // Dropping it does not close the handle. Rusqlite registers all three hooks
    // with sqlite3_set_clientdata: SQLite owns the closure until the hook is
    // replaced or the owning connection closes, not until this wrapper drops.
    let mut borrowed = unsafe { Connection::from_handle(conn.handle())? };
    install(&mut borrowed)
}

pub(super) fn authorizer<F>(conn: &Connection, hook: Option<F>) -> Result<()>
where
    F: FnMut(AuthContext<'_>) -> Authorization + Send + 'static,
{
    register(conn, |borrowed| borrowed.authorizer(hook))
}

pub(super) fn commit_hook<F>(conn: &Connection, hook: F) -> Result<()>
where
    F: FnMut() -> bool + Send + 'static,
{
    register(conn, |borrowed| borrowed.commit_hook(Some(hook)))
}

pub(super) fn busy_handler<F>(conn: &Connection, hook: F) -> Result<()>
where
    F: FnMut(i32) -> bool + Send + 'static,
{
    register(conn, |borrowed| borrowed.busy_handler(Some(hook)))
}

#[test]
fn sqlite_hook_adapter_is_test_only() {
    let production = crate::source_scan_context::production_text(super::SOURCE);
    assert!(!crate::source_scan::code(&production).contains("sqlite_test_hooks"));
}

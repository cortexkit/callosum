//! Give a SQLite file's unused pages back to the disk.
//!
//! SQLite keeps the pages of deleted rows inside the file for later use and
//! never shrinks it, so a file stays at the largest size it ever had. Backups
//! copy all of it. [`compact`] rewrites the file once most of it is unused.

use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use rusqlite::Connection;

const MB: u64 = 1024 * 1024;
/// Less than this isn't worth a rewrite.
const MIN_UNUSED: u64 = 64 * MB;
/// The rewrite holds up startup and starts over if it is interrupted. More
/// data than this could take longer than a supervisor waits for a start.
const MAX_USED: u64 = 512 * MB;
/// What must stay free on each volume once the copies are written.
const SPARE: u64 = 256 * MB;

#[derive(Debug)]
pub(super) struct Compacted {
    pub before_bytes: u64,
    pub after_bytes: u64,
    pub took: Duration,
}

/// Rewrite the database at `path` without its unused pages if they are at least
/// half of it and at least 64 MB. Returns `None` when there is nothing to gain.
/// An error leaves the database as it was.
///
/// `conn` must be the only connection to the database and outside a
/// transaction. The caller must not rely on the rowids of tables without an
/// INTEGER PRIMARY KEY, which a rewrite can change.
pub(super) fn compact(conn: &Connection, path: &Path) -> Result<Option<Compacted>, String> {
    let volumes = Volumes {
        temporary: temporary_directory().ok_or("found no directory for SQLite's temporary copy")?,
        free_bytes: |path: &Path| subc_os::host::disk_space(path).map(|space| space.free_bytes),
    };
    compact_on(conn, path, &volumes)
}

struct Volumes<F> {
    temporary: PathBuf,
    free_bytes: F,
}

fn compact_on(
    conn: &Connection,
    path: &Path,
    volumes: &Volumes<impl Fn(&Path) -> Option<u64>>,
) -> Result<Option<Compacted>, String> {
    let number = |pragma: &str| -> Result<u64, String> {
        conn.query_row(&format!("PRAGMA {pragma}"), [], |row| row.get::<_, i64>(0))
            .map_err(|error| error.to_string())
            .and_then(|value| u64::try_from(value).map_err(|error| error.to_string()))
    };
    let page = number("page_size")?;
    let total = number("page_count")? * page;
    let unused = number("freelist_count")? * page;
    let used = total.saturating_sub(unused);
    if unused < MIN_UNUSED || unused < used || used > MAX_USED {
        return Ok(None);
    }
    // SQLite first builds the compacted copy in its temporary directory, then
    // writes it into the write-ahead log beside the database. Count both for
    // the database's volume, which can hold the temporary directory too.
    for (directory, needed) in [
        (path.parent().unwrap_or(path), 2 * used),
        (&volumes.temporary, used),
    ] {
        let free = (volumes.free_bytes)(directory)
            .ok_or_else(|| format!("could not read the free space of {}", directory.display()))?;
        if free < needed + SPARE {
            return Err(format!(
                "{} has {} MB free, and {} MB is needed",
                directory.display(),
                free / MB,
                (needed + SPARE) / MB
            ));
        }
    }
    let started = Instant::now();
    conn.execute_batch("VACUUM")
        .map_err(|error| error.to_string())?;
    // The file shrinks when the log is written back. If something still reads
    // the log, a later checkpoint does that instead.
    conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
        .map_err(|error| error.to_string())?;
    Ok(Some(Compacted {
        before_bytes: total,
        after_bytes: number("page_count")? * page,
        took: started.elapsed(),
    }))
}

/// The directory SQLite puts temporary files in: the first of its candidates
/// that is a directory.
fn temporary_directory() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        ["SQLITE_TMPDIR", "TMPDIR"]
            .into_iter()
            .filter_map(std::env::var_os)
            .map(PathBuf::from)
            .chain(["/var/tmp", "/usr/tmp", "/tmp"].map(PathBuf::from))
            .find(|path| path.is_dir())
    }
    #[cfg(not(unix))]
    {
        Some(std::env::temp_dir()).filter(|path| path.is_dir())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Database {
        conn: Connection,
        dir: PathBuf,
    }

    impl Database {
        /// A WAL database holding `rows` rows of about 1 MB, all but `kept`
        /// of them deleted.
        fn new(rows: usize, kept: usize) -> Self {
            let dir = std::env::temp_dir().join(format!("compaction-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let conn = Connection::open(dir.join("store.db")).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute_batch("CREATE TABLE t (id INTEGER PRIMARY KEY, body BLOB);")
                .unwrap();
            for id in 0..rows {
                conn.execute(
                    "INSERT INTO t VALUES (?1, zeroblob(1048576))",
                    [i64::try_from(id).unwrap()],
                )
                .unwrap();
            }
            conn.execute(
                "DELETE FROM t WHERE id >= ?1",
                [i64::try_from(kept).unwrap()],
            )
            .unwrap();
            conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))
                .unwrap();
            Self { conn, dir }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("store.db")
        }

        fn size(&self) -> u64 {
            std::fs::metadata(self.path()).unwrap().len()
        }

        fn compact(&self, free: impl Fn(&Path) -> Option<u64>) -> Result<bool, String> {
            let volumes = Volumes {
                temporary: PathBuf::from("/temporary"),
                free_bytes: free,
            };
            compact_on(&self.conn, &self.path(), &volumes).map(|done| done.is_some())
        }
    }

    impl Drop for Database {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    #[test]
    fn a_mostly_empty_database_shrinks_and_keeps_its_rows() {
        let database = Database::new(90, 10);
        let before = database.size();
        assert!(before > 90 * MB);
        let done = compact(&database.conn, &database.path()).unwrap().unwrap();
        assert_eq!(done.before_bytes, before);
        assert_eq!(done.after_bytes, database.size());
        assert!(database.size() < 12 * MB);
        let rows: i64 = database
            .conn
            .query_row("SELECT COUNT(*) FROM t", [], |row| row.get(0))
            .unwrap();
        assert_eq!(rows, 10);
        assert!(
            compact(&database.conn, &database.path()).unwrap().is_none(),
            "there is nothing left to gain"
        );
    }

    #[test]
    fn a_database_with_little_unused_space_is_left_alone() {
        for (rows, kept) in [(40, 0), (150, 80)] {
            let database = Database::new(rows, kept);
            let before = database.size();
            assert_eq!(database.compact(|_| Some(u64::MAX)), Ok(false));
            assert_eq!(database.size(), before);
        }
    }

    #[test]
    fn a_volume_without_room_or_an_answer_prevents_the_rewrite() {
        let database = Database::new(90, 10);
        let before = database.size();
        let temporary = Path::new("/temporary");
        // 10 MB is used: one copy goes to the temporary directory, and two
        // must fit beside the database.
        for (beside, elsewhere) in [
            (Some(SPARE + 15 * MB), Some(u64::MAX)),
            (Some(u64::MAX), Some(SPARE + 5 * MB)),
            (None, Some(u64::MAX)),
            (Some(u64::MAX), None),
        ] {
            let free = |path: &Path| if path == temporary { elsewhere } else { beside };
            assert!(database.compact(free).is_err());
            assert_eq!(database.size(), before);
        }
        let enough = |path: &Path| {
            let copies = if path == temporary { 1 } else { 2 };
            Some(SPARE + copies * 11 * MB)
        };
        assert_eq!(database.compact(enough), Ok(true));
    }

    #[test]
    fn a_busy_database_is_left_as_it_was() {
        let database = Database::new(90, 10);
        let before = database.size();
        let other = Connection::open(database.path()).unwrap();
        other.execute_batch("BEGIN IMMEDIATE").unwrap();
        database.conn.busy_timeout(Duration::ZERO).unwrap();
        assert!(database.compact(|_| Some(u64::MAX)).is_err());
        other.execute_batch("ROLLBACK").unwrap();
        assert_eq!(database.size(), before);
        assert_eq!(database.compact(|_| Some(u64::MAX)), Ok(true));
    }
}

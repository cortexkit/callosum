use super::*;
use std::path::PathBuf;

pub fn valid_kept_folder_name(name: &str) -> bool {
    let Some(date) = name.strip_prefix("before-") else {
        return false;
    };
    let Some(base) = date.get(..10) else {
        return false;
    };
    base.bytes().enumerate().all(|(i, b)| match i {
        4 | 7 => b == b'-',
        _ => b.is_ascii_digit(),
    }) && (date.len() == 10
        || date
            .get(10..)
            .and_then(|n| n.strip_prefix('-'))
            .and_then(|n| n.parse::<u64>().ok())
            .is_some_and(|n| n >= 2))
}

/// Kept folders are ordered by the day and then by the number within that day.
pub fn latest_kept_folder(dir: &Path) -> std::io::Result<Option<PathBuf>> {
    let mut latest = None;
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| valid_kept_folder_name(name)) else {
            continue;
        };
        if !entry.file_type()?.is_dir() {
            continue;
        }
        let (day, number) = name.split_at("before-".len() + 10);
        let number = number.strip_prefix('-').map_or(Ok(1), str::parse::<u64>);
        let Ok(number) = number else { continue };
        latest = latest.max(Some((day.to_owned(), number, name.to_owned())));
    }
    Ok(latest.map(|(_, _, name)| dir.join(name)))
}

/// Read the previous identity's name only until the current identity has a name of its own.
/// Neither database is migrated, and a store that cannot supply a name is treated as absent.
pub fn kept_enrollment_name(path: &Path, own: PublicKey) -> Option<String> {
    let current = pairing_cli::open_daemon_migrated_store_read_only(path).ok()?;
    let has_name: bool = current
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM rdv_own_registry_name WHERE own_pubkey_hex = ?1)",
            [own.to_hex()],
            |row| row.get(0),
        )
        .ok()?;
    if has_name {
        return None;
    }
    let kept = latest_kept_folder(path.parent()?)
        .ok()??
        .join(path.file_name()?);
    let previous = pairing_cli::open_daemon_migrated_store_read_only(&kept).ok()?;
    previous
        .query_row(
            "SELECT name FROM rdv_own_registry_name WHERE own_pubkey_hex =
                (SELECT public_key_hex FROM fed_identity WHERE id = 0)",
            [],
            |row| row.get(0),
        )
        .ok()
}

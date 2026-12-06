use super::*;

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "callosum-atomic-{}-{:016x}",
            std::process::id(),
            rand::random::<u64>()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn file(&self) -> PathBuf {
        self.0.join("state")
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn a_long_valid_destination_name_does_not_limit_staging() {
    let dir = Directory::new();
    let path = dir.0.join("a".repeat(245));
    fs::write(&path, b"old").expect("the destination name itself fits");
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    assert_eq!(staged.temporary_path().parent(), path.parent());
    staged.write_all(b"new").unwrap();
    staged.publish(false).unwrap();
    assert_eq!(fs::read(path).unwrap(), b"new");
}

#[test]
fn replacement_is_staged_in_unique_same_directory_files() {
    let dir = Directory::new();
    let path = dir.file();
    fs::write(&path, b"old").unwrap();
    let mut first = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    let second = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    assert_ne!(first.temporary_path(), second.temporary_path());
    assert_eq!(first.temporary_path().parent(), path.parent());
    let temporary = first.temporary_path().to_owned();
    first.write_all(b"new").unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"old");
    first.publish(false).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"new");
    assert!(!temporary.exists());
    let abandoned = second.temporary_path().to_owned();
    drop(second);
    assert!(!abandoned.exists());
}

#[test]
fn exclusive_publication_keeps_a_concurrent_winner() {
    let dir = Directory::new();
    let path = dir.file();
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    staged.write_all(b"loser").unwrap();
    fs::write(&path, b"winner").unwrap();
    assert_eq!(
        staged.publish(true).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&path).unwrap(), b"winner");
    assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
}

#[test]
fn exclusive_publication_reports_failure_of_its_directory_barrier() {
    let dir = Directory::new();
    let path = dir.file();
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    let temporary = staged.temporary_path().to_owned();
    staged.write_all(b"evidence").unwrap();

    let error = staged
        .publish_with_barriers(
            true,
            |parent| {
                assert_eq!(parent, dir.0);
                assert_eq!(
                    fs::read(&path).unwrap(),
                    b"evidence",
                    "sync after installing the name"
                );
                Err(io::Error::other("directory barrier failed"))
            },
            |_, _| panic!("exclusive publication must not replace anyone else's file"),
        )
        .unwrap_err();
    assert_eq!(error.to_string(), "directory barrier failed");
    assert!(!temporary.exists());
}

#[cfg(unix)]
#[test]
fn owner_only_mode_is_set_before_writing_and_survives_publication() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Directory::new();
    let path = dir.file();
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    assert_eq!(
        fs::metadata(staged.temporary_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600,
        "temporary file must be owner-only before writing"
    );
    staged.write_all(b"secret").unwrap();
    staged.publish(false).unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[cfg(unix)]
#[test]
fn explicit_permissions_are_preserved() {
    use std::os::unix::fs::PermissionsExt;
    let dir = Directory::new();
    let path = dir.file();
    let mut staged =
        AtomicFile::new(&path, FileMode::Preserve(Permissions::from_mode(0o640))).unwrap();
    assert_eq!(
        fs::metadata(staged.temporary_path())
            .unwrap()
            .permissions()
            .mode()
            & 0o077,
        0,
        "preserved public permissions must not expose staging bytes while writing"
    );
    staged.write_all(b"profile").unwrap();
    staged.publish(false).unwrap();
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[cfg(unix)]
#[test]
fn symlinks_are_refused_at_creation_and_publication() {
    use std::os::unix::fs::symlink;
    let dir = Directory::new();
    let path = dir.file();
    let target = dir.0.join("operator");
    fs::write(&target, b"operator").unwrap();
    symlink(&target, &path).unwrap();
    assert!(
        AtomicFile::new(&path, FileMode::OwnerOnly).is_err(),
        "a destination symlink must be refused"
    );
    fs::remove_file(&path).unwrap();
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    staged.write_all(b"replacement").unwrap();
    symlink(&target, &path).unwrap();
    assert!(
        staged.publish(false).is_err(),
        "a symlink substituted while writing must be refused"
    );
    assert_eq!(fs::read(&target).unwrap(), b"operator");
    assert!(fs::symlink_metadata(&path)
        .unwrap()
        .file_type()
        .is_symlink());
    fs::remove_file(&path).unwrap();
    symlink(dir.0.join("missing"), &path).unwrap();
    assert!(
        AtomicFile::new(&path, FileMode::OwnerOnly).is_err(),
        "dangling symlinks must also be refused"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_failed_file_sync_never_publishes() {
    let dir = Directory::new();
    let path = dir.file();
    fs::write(&path, b"old").unwrap();
    let mut staged = AtomicFile::new(&path, FileMode::OwnerOnly).unwrap();
    staged.write_all(b"new").unwrap();
    // /dev/null rejects fsync on Linux. Use a real failing syscall rather than
    // a mock that might acknowledge a sync the writer never attempted.
    staged.file = Some(File::open("/dev/null").unwrap());
    let temporary = staged.temporary_path().to_owned();
    assert!(
        staged.publish(false).is_err(),
        "a failed file fsync must prevent publication"
    );
    assert_eq!(fs::read(path).unwrap(), b"old");
    assert!(!temporary.exists());
}

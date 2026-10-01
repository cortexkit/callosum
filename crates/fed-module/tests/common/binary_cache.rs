//! Publish build outputs at stable content-addressed paths, never at cargo's mutable paths.

use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

pub(crate) fn cache_root() -> PathBuf {
    let base = std::env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(std::env::var_os("HOME").expect("HOME or XDG_CACHE_HOME must be set"))
                .join(".cache")
        });
    base.join("cortexkit/callosum-test-bins")
}

fn read_source(source: &Path) -> io::Result<(Vec<u8>, fs::Permissions)> {
    // Open once: a cargo relink after opening cannot change the inode being read.
    let mut file = fs::File::open(source)?;
    let permissions = file.metadata()?.permissions();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok((bytes, permissions))
}

fn install(
    root: &Path,
    name: &str,
    bytes: &[u8],
    permissions: fs::Permissions,
    before_write: impl FnOnce(),
    halfway: impl FnOnce(&Path),
) -> io::Result<PathBuf> {
    fs::create_dir_all(root)?;
    let digest = format!("{:x}", Sha256::digest(bytes));
    let destination = root.join(format!("{name}-{}", &digest[..16]));
    if destination.exists() {
        return Ok(destination);
    }
    before_write();
    let temporary = root.join(format!(
        ".{}",
        super::unique_temp_dir(name)
            .file_name()
            .unwrap()
            .to_string_lossy()
    ));
    let result = (|| {
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        let split = bytes.len() / 2;
        file.write_all(&bytes[..split])?;
        // The hook lets tests observe publication while both writers are incomplete.
        halfway(&destination);
        file.write_all(&bytes[split..])?;
        file.set_permissions(permissions)?;
        drop(file);
        fs::rename(&temporary, &destination)?;
        Ok(destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

pub(crate) fn build_binary(root: &Path, target: Option<&Path>, name: &str) -> PathBuf {
    let cache = cache_root();
    fs::create_dir_all(&cache).expect("create test binary cache");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cache.join(".build.lock"))
        .expect("open test binary build lock");
    fs2::FileExt::lock_exclusive(&lock).expect("lock test binary builds");
    let source = target
        .map(Path::to_path_buf)
        .unwrap_or_else(|| root.join("target"))
        .join("debug")
        .join(name);
    for attempt in 1..=3 {
        let mut command = std::process::Command::new(env!("CARGO"));
        command.current_dir(root).args(["build", "--bin", name]);
        if let Some(target) = target {
            command.env("CARGO_TARGET_DIR", target);
        }
        let status = command
            .status()
            .unwrap_or_else(|e| panic!("run cargo build for {name}: {e}"));
        assert!(status.success(), "building {name} failed");
        match read_source(&source) {
            Ok((bytes, permissions)) => {
                return install(&cache, name, &bytes, permissions, || {}, |_| {})
                    .unwrap_or_else(|e| panic!("cache {name} from {}: {e}", source.display()))
            }
            Err(error) if attempt < 3 && error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => panic!(
                "read {name} build output {} after {attempt} of 3 attempts: {error}",
                source.display()
            ),
        }
    }
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{MetadataExt, PermissionsExt},
        sync::{Arc, Barrier},
    };

    struct TestDir(PathBuf);

    impl Drop for TestDir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn fixture() -> (TestDir, PathBuf, PathBuf) {
        let dir = TestDir(super::super::unique_temp_dir("binary-cache-test"));
        fs::create_dir_all(&dir.0).unwrap();
        let source = dir.0.join("source");
        fs::write(&source, b"abc").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o755)).unwrap();
        let cache = dir.0.join("cache");
        (dir, source, cache)
    }

    fn copy(source: &Path, cache: &Path) -> PathBuf {
        let (bytes, permissions) = read_source(source).unwrap();
        install(cache, "fixture", &bytes, permissions, || {}, |_| {}).unwrap()
    }

    #[test]
    fn binary_cache_reuses_identical_bytes() {
        let (_dir, source, cache) = fixture();
        let first = copy(&source, &cache);
        let inode = fs::metadata(&first).unwrap().ino();
        let second = copy(&source, &cache);
        assert_eq!(first, second);
        assert_eq!(first.file_name().unwrap(), "fixture-ba7816bf8f01cfea");
        assert_eq!(fs::read(first).unwrap(), fs::read(source).unwrap());
        assert_eq!(
            inode,
            fs::metadata(second).unwrap().ino(),
            "cache hit must not recopy"
        );
    }

    #[test]
    fn binary_cache_changed_content_has_new_key() {
        let (_dir, source, cache) = fixture();
        let first = copy(&source, &cache);
        fs::write(&source, b"different content").unwrap();
        let second = copy(&source, &cache);
        assert_ne!(first, second);
        assert_eq!(fs::read(first).unwrap(), b"abc");
        assert_eq!(fs::read(second).unwrap(), b"different content");
    }

    #[test]
    fn binary_cache_concurrent_publication_is_atomic() {
        let (_dir, source, cache) = fixture();
        let bytes = vec![0x5a; 1024 * 1024];
        fs::write(&source, &bytes).unwrap();
        let barrier = Arc::new(Barrier::new(2));
        let writers: Vec<_> = (0..2)
            .map(|_| {
                let barrier = barrier.clone();
                let source = source.clone();
                let cache = cache.clone();
                std::thread::spawn(move || {
                    let (bytes, permissions) = read_source(&source).unwrap();
                    install(
                        &cache,
                        "fixture",
                        &bytes,
                        permissions,
                        || {
                            barrier.wait();
                        },
                        |destination| {
                            barrier.wait();
                            let observed = fs::read(destination);
                            // Neither writer can finish until both have checked the public path.
                            barrier.wait();
                            if let Ok(observed) = observed {
                                assert!(
                                    observed == bytes,
                                    "public cache path exposed a partial binary ({} of {} bytes)",
                                    observed.len(),
                                    bytes.len()
                                );
                            }
                        },
                    )
                    .unwrap()
                })
            })
            .collect();
        let paths: Vec<_> = writers
            .into_iter()
            .map(|writer| writer.join().unwrap())
            .collect();
        assert_eq!(paths[0], paths[1]);
        assert_eq!(fs::read(&paths[0]).unwrap(), bytes);
        assert_eq!(
            fs::metadata(&paths[0]).unwrap().permissions().mode() & 0o111,
            0o111
        );
        assert_eq!(
            fs::read_dir(cache).unwrap().count(),
            1,
            "no scratch files remain"
        );
    }

    #[test]
    #[ignore = "builds the sibling subconscious repo"]
    fn binary_cache_real_build_reuses_path() {
        let first = super::super::build_subc_binary("fake-aft-stub");
        let second = super::super::build_subc_binary("fake-aft-stub");
        assert_eq!(first, second);
        assert_eq!(first.parent().unwrap(), cache_root());
        assert_eq!(
            fs::read(first).unwrap(),
            fs::read(super::super::subconscious_root().join("target/debug/fake-aft-stub")).unwrap()
        );
    }
}

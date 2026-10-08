//! Publish build outputs at stable content-addressed paths, never at cargo's
//! mutable paths, and give every binary a test runs a `ckdev-` file name.

use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::{Mutex, Once},
    time::{Duration, SystemTime},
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
        // Never open a cached binary for writing, not even to refresh its
        // mtime. Doing that on every cache hit made daemons that other tests
        // had just started from the same file fail to come up (most likely
        // macOS revalidating the code signature of a vnode opened for write),
        // and the failures went away once it was removed. So pruning goes by
        // install time, not by last use.
        prune(root, name, &destination);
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
        prune(root, name, &destination);
        Ok(destination)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// How many builds of one binary the cache keeps. Each change to the sibling
/// repository is a new build (ck-subc is about 37 MB), so without a bound the
/// cache grows by one entry per upstream change for as long as rigs run.
const KEEP_PER_NAME: usize = 3;

/// Delete all but the `KEEP_PER_NAME` most recently used builds of `name`,
/// never `current`. Callers hold the build lock, so no other rig is installing
/// into the cache meanwhile; a rig already running an older build keeps its
/// open file, since deleting the path doesn't affect a running process.
/// Failures are ignored: an entry left behind is only disk space.
fn prune(root: &Path, name: &str, current: &Path) {
    let prefix = format!("{name}-");
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    let mut builds: Vec<(std::time::SystemTime, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|file| file.strip_prefix(&prefix))
                .is_some_and(|key| key.len() == 16 && key.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .filter_map(|entry| Some((entry.metadata().ok()?.modified().ok()?, entry.path())))
        .collect();
    builds.sort_by_key(|build| std::cmp::Reverse(build.0));
    for (_, path) in builds.into_iter().skip(KEEP_PER_NAME) {
        if path != current {
            let _ = fs::remove_file(path);
        }
    }
}

type BuildKey = (PathBuf, PathBuf, String);
type ResolvedBuilds = Mutex<BTreeMap<BuildKey, PathBuf>>;

/// Source inputs are stable for a test process. Resolve each repo/target/name
/// once, before later rig starts reuse the immutable content-addressed path.
pub(crate) fn build_binary(root: &Path, target: Option<&Path>, name: &str) -> PathBuf {
    static BUILDS: ResolvedBuilds = Mutex::new(BTreeMap::new());
    build_binary_with_runner(&BUILDS, &cache_root(), root, target, name, |command| {
        command.output()
    })
}

fn build_binary_with_runner(
    builds: &ResolvedBuilds,
    cache: &Path,
    root: &Path,
    target: Option<&Path>,
    name: &str,
    mut run: impl FnMut(&mut std::process::Command) -> io::Result<std::process::Output>,
) -> PathBuf {
    let root = root
        .canonicalize()
        .expect("binary source repository exists");
    let target_dir = target
        .map(|path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            }
        })
        .unwrap_or_else(|| root.join("target"));
    let target_dir = target_dir.canonicalize().unwrap_or(target_dir);
    let key = (root.clone(), target_dir.clone(), name.to_string());
    // Hold this lock through publication so concurrent starts also build once.
    let mut builds = builds
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(path) = builds.get(&key) {
        return path.clone();
    }
    fs::create_dir_all(cache).expect("create test binary cache");
    let lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(cache.join(".build.lock"))
        .expect("open test binary build lock");
    fs2::FileExt::lock_exclusive(&lock).expect("lock test binary builds");
    let source = target_dir.join("debug").join(name);
    for attempt in 1..=3 {
        let mut command = std::process::Command::new(env!("CARGO"));
        // Refuse a stale sibling lockfile instead of rewriting another checkout's Cargo.lock.
        command
            .current_dir(&root)
            .args(["build", "--locked", "--bin", name]);
        if target.is_some() {
            command.env("CARGO_TARGET_DIR", &target_dir);
        } else {
            // An inherited CARGO_TARGET_DIR would build somewhere other than
            // `<root>/target`, where `source` reads the binary from.
            command.env_remove("CARGO_TARGET_DIR");
        }
        // Capture the build's output rather than inheriting the test's stdio.
        // Inherited, cargo's progress lines ("Finished ...", "Blocking waiting
        // for file lock ...") land in the middle of libtest's own
        // `test NAME ... ok` lines, which breaks anything that parses the test
        // run's output. A failed build still shows everything cargo printed.
        let output =
            run(&mut command).unwrap_or_else(|e| panic!("run cargo build for {name}: {e}"));
        assert!(
            output.status.success(),
            "building {name} in {} failed ({}):\n--- stdout ---\n{}\n--- stderr ---\n{}",
            root.display(),
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        match read_source(&source) {
            Ok((bytes, permissions)) => {
                let cached = install(cache, name, &bytes, permissions, || {}, |_| {})
                    .unwrap_or_else(|e| panic!("cache {name} from {}: {e}", source.display()));
                // Memoize the owned link, not the cache entry: a later prune may
                // delete the cache pathname, but this process's link survives it.
                let path = owned_dev_link(&cached, name);
                builds.insert(key, path.clone());
                return path;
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

fn owned_dev_link(cached: &Path, name: &str) -> PathBuf {
    // Called while the build/prune lock is held: no other builder can remove
    // the cache pathname before this process owns an independent hard link.
    ckdev_binary(cached, name.strip_prefix("ck-").unwrap_or(name))
}

/// Build `name` (a `[[bin]]` of the sibling subconscious workspace) and return
/// an owned development link, created before releasing the cache build lock.
pub(crate) fn build_subc_binary(name: &str) -> PathBuf {
    build_binary(&super::subconscious_root(), None, name)
}

/// File-name prefix of every binary a test or rig runs.
///
/// A process named `ck-<name>` must be a production binary run from
/// `~/.local/share/cortexkit/bin/` or `~/.local/share/cortexkit/staging/`.
/// macOS shows a process by its executable's file name, so a rig daemon run
/// from this cache (`ck-subc-<hash>`) or from cargo's `target/debug/ck-callosum`
/// would show in Activity Monitor as the production daemon.
pub(crate) const DEV_PREFIX: &str = "ckdev-";

/// Scratch directories for [`ckdev_binary`] links are named
/// `<DEV_LINK_LABEL>-<pid>-<n>` in the system temp directory.
const DEV_LINK_LABEL: &str = "ckdev-bin";

/// A scratch directory older than this belongs to a finished test process and
/// is removed. Its hard link would otherwise keep a superseded 37 MB ck-subc
/// build alive after the cache has pruned its own entry.
const DEV_LINK_MAX_AGE: Duration = Duration::from_secs(24 * 60 * 60);

/// Return a path to `source` whose file name is `ckdev-<name>`, for a binary a
/// test spawns or names as a supervised module's `program`.
///
/// The path is a hard link in a scratch directory that belongs to this test
/// process. A hard link shares the inode, so the code signature is the one
/// macOS has already assessed and launching it costs no fresh syspolicyd scan.
/// The link is copied only when it would cross volumes. Neither path opens
/// `source` for writing: rewriting a cached executable in place made daemons
/// that other tests had started from it fail to come up.
///
/// The same `source` and `name` return the same link for the life of the
/// process, so a test that runs the CLI hundreds of times makes one link. The
/// link is never deleted while the process runs: a daemon re-executes its own
/// file and restarts its modules from their `program` paths.
pub(crate) fn ckdev_binary(source: &Path, name: &str) -> PathBuf {
    assert!(
        !name.is_empty()
            && !name.contains(std::path::is_separator)
            && !name.starts_with("ck-")
            && !name.starts_with(DEV_PREFIX),
        "ckdev_binary takes the bare name (`subc`, not `ck-subc`): {name:?}"
    );
    static LINKS: Mutex<BTreeMap<(PathBuf, String), PathBuf>> = Mutex::new(BTreeMap::new());
    static PRUNE: Once = Once::new();
    let mut links = LINKS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let key = (source.to_path_buf(), name.to_string());
    if let Some(link) = links.get(&key) {
        return link.clone();
    }
    PRUNE.call_once(|| prune_dev_link_dirs(&std::env::temp_dir()));
    let directory = super::unique_temp_dir(DEV_LINK_LABEL);
    fs::create_dir_all(&directory)
        .unwrap_or_else(|e| panic!("create {}: {e}", directory.display()));
    let link = directory.join(format!("{DEV_PREFIX}{name}"));
    match fs::hard_link(source, &link) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::CrossesDevices => {
            fs::copy(source, &link)
                .unwrap_or_else(|e| panic!("copy {} to {}: {e}", source.display(), link.display()));
        }
        Err(error) => panic!(
            "hard-link {} as {}: {error}",
            source.display(),
            link.display()
        ),
    }
    links.insert(key, link.clone());
    link
}

/// Remove [`ckdev_binary`] scratch directories older than [`DEV_LINK_MAX_AGE`].
/// Failures are ignored: a directory left behind is only disk space.
fn prune_dev_link_dirs(temp: &Path) {
    let Ok(entries) = fs::read_dir(temp) else {
        return;
    };
    let prefix = format!("{DEV_LINK_LABEL}-");
    for entry in entries.filter_map(Result::ok) {
        let file_name = entry.file_name();
        let Some(suffix) = file_name.to_str().and_then(|n| n.strip_prefix(&prefix)) else {
            continue;
        };
        // Only `<pid>-<n>`, the shape unique_temp_dir gives this label.
        let shaped = suffix.split_once('-').is_some_and(|(pid, n)| {
            [pid, n]
                .iter()
                .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
        });
        let stale = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| SystemTime::now().duration_since(modified).ok())
            .is_some_and(|age| age > DEV_LINK_MAX_AGE);
        if shaped && stale {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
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

    fn successful_build() -> std::process::Output {
        use std::os::unix::process::ExitStatusExt;
        std::process::Output {
            status: std::process::ExitStatus::from_raw(0),
            stdout: Vec::new(),
            stderr: Vec::new(),
        }
    }

    #[test]
    fn binary_resolution_builds_once_per_process_key() {
        let (dir, source, cache) = fixture();
        let builds = ResolvedBuilds::new(BTreeMap::new());
        let target = dir.0.join("target");
        fs::create_dir_all(target.join("debug")).unwrap();
        let mut invocations = 0;
        let mut resolve = || {
            build_binary_with_runner(&builds, &cache, &dir.0, None, "fixture", |command| {
                invocations += 1;
                assert_eq!(
                    command.get_current_dir(),
                    Some(dir.0.canonicalize().unwrap().as_path())
                );
                assert_eq!(
                    command.get_args().collect::<Vec<_>>(),
                    ["build", "--locked", "--bin", "fixture"]
                );
                fs::copy(&source, target.join("debug/fixture"))?;
                Ok(successful_build())
            })
        };
        let first = resolve();
        let before = fs::metadata(&first).unwrap();
        // A hit must skip cargo, reading its mutable output, and publication.
        fs::remove_file(target.join("debug/fixture")).unwrap();
        let second = resolve();
        assert_eq!(invocations, 1, "the second resolve must not invoke cargo");
        assert_eq!(first, second);
        // The resolved path is the process's owned dev link to the cache entry.
        assert_eq!(
            first.file_name().unwrap().to_str().unwrap(),
            format!("{DEV_PREFIX}fixture")
        );
        let after = fs::metadata(second).unwrap();
        assert_eq!(before.ino(), after.ino());
        assert_eq!(before.modified().unwrap(), after.modified().unwrap());
    }

    #[test]
    fn binary_resolution_separates_repository_target_and_name() {
        let (dir, source, cache) = fixture();
        let builds = ResolvedBuilds::new(BTreeMap::new());
        let mut invocations = 0;
        for (repo, target, name) in [
            ("repo-a", "target-a", "fixture"),
            ("repo-a", "target-a", "fixture"),
            ("repo-b", "target-a", "fixture"),
            ("repo-a", "target-b", "fixture"),
            ("repo-a", "target-a", "other"),
        ] {
            let root = dir.0.join(repo);
            let target = dir.0.join(target);
            fs::create_dir_all(&root).unwrap();
            fs::create_dir_all(target.join("debug")).unwrap();
            let path =
                build_binary_with_runner(&builds, &cache, &root, Some(&target), name, |command| {
                    invocations += 1;
                    assert!(command
                        .get_envs()
                        .any(|(key, value)| key == "CARGO_TARGET_DIR"
                            && value == Some(target.canonicalize().unwrap().as_os_str())));
                    fs::copy(&source, target.join("debug").join(name))?;
                    Ok(successful_build())
                });
            assert_eq!(fs::read(path).unwrap(), b"abc");
        }
        assert_eq!(
            invocations, 4,
            "only identical build keys share a resolution"
        );
    }

    #[test]
    fn build_and_dev_link_survives_concurrent_prune() {
        let (_dir, source, cache) = fixture();
        let cached = copy(&source, &cache);
        let dev = owned_dev_link(&cached, "fixture");
        let pruner = std::thread::spawn(move || fs::remove_file(cached).unwrap());
        pruner.join().unwrap();
        assert_eq!(fs::read(&dev).ok(), Some(b"abc".to_vec()),
            "build must return an owned dev link before a concurrent prune can delete the cache entry");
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
    fn binary_cache_keeps_only_the_newest_builds_per_name() {
        let (_dir, source, cache) = fixture();
        fs::create_dir_all(&cache).unwrap();
        let base = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
        // Place five aged builds directly, without `copy`, which would prune
        // while the fixture is still being built.
        let mut paths = Vec::new();
        for n in 0..5u64 {
            let content = format!("build {n}");
            let digest = format!("{:x}", Sha256::digest(content.as_bytes()));
            let path = cache.join(format!("fixture-{}", &digest[..16]));
            fs::write(&path, &content).unwrap();
            fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(base + std::time::Duration::from_secs(n * 60))
                .unwrap();
            paths.push(path);
        }
        // An entry for another binary must never be pruned with this one.
        let other = cache.join("other-0123456789abcdef");
        fs::write(&other, b"x").unwrap();

        // Reusing the oldest build returns it and keeps it (it is the entry
        // being handed out), plus the three newest installs. Build 1 goes.
        fs::write(&source, "build 0").unwrap();
        assert_eq!(copy(&source, &cache), paths[0]);

        let kept: std::collections::BTreeSet<_> = fs::read_dir(&cache)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        let expected: std::collections::BTreeSet<_> = [
            paths[0].clone(),
            paths[2].clone(),
            paths[3].clone(),
            paths[4].clone(),
            other,
        ]
        .into();
        assert_eq!(kept, expected);
    }

    #[test]
    fn ckdev_binary_hard_links_under_a_dev_name_without_touching_the_source() {
        let (_dir, source, _cache) = fixture();
        let before = fs::metadata(&source).unwrap();
        let link = ckdev_binary(&source, "fixture");
        assert_eq!(link.file_name().unwrap(), "ckdev-fixture");
        let linked = fs::metadata(&link).unwrap();
        // Same inode: a hard link, so macOS sees the binary it already assessed.
        assert_eq!(linked.ino(), before.ino());
        assert_eq!(linked.permissions().mode(), before.permissions().mode());
        assert_eq!(
            fs::metadata(&source).unwrap().modified().unwrap(),
            before.modified().unwrap(),
            "the source must never be opened for writing"
        );
        assert_eq!(
            ckdev_binary(&source, "fixture"),
            link,
            "one link per binary and name"
        );
        fs::remove_dir_all(link.parent().unwrap()).unwrap();
    }

    #[test]
    #[should_panic(expected = "bare name")]
    fn ckdev_binary_refuses_a_production_name() {
        let (_dir, source, _cache) = fixture();
        ckdev_binary(&source, "ck-fixture");
    }

    #[test]
    #[ignore = "builds the sibling subconscious repo"]
    fn binary_cache_real_build_reuses_path() {
        let first = super::super::build_subc_binary("fake-aft-stub");
        let second = super::super::build_subc_binary("fake-aft-stub");
        assert_eq!(first, second);
        assert_eq!(first.file_name().unwrap(), "ckdev-fake-aft-stub");
        assert_ne!(
            first.parent().unwrap(),
            cache_root(),
            "builds return an owned dev link, not a pruneable cache path"
        );
        assert_eq!(
            fs::read(first).unwrap(),
            fs::read(super::super::subconscious_root().join("target/debug/fake-aft-stub")).unwrap()
        );
    }
}

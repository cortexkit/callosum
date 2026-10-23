//! Resolve sibling builds once per test process. `cortexkit-test-support` copies
//! their executables under `ckdev-` names, publishes them atomically, and prunes
//! old cache entries; tests never execute Cargo's mutable build outputs.

pub(crate) use cortexkit_test_support::ckdev_binary;
use cortexkit_test_support::{cached_sibling_binary, checked_output, sibling_revision};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    sync::{Arc, Mutex, OnceLock},
};

pub(crate) const DEV_PREFIX: &str = "ckdev-";
type BuildKey = (PathBuf, PathBuf, String);
/// One slot per build key. The map lock is held only to find or add a slot;
/// the slot itself makes concurrent callers of one key wait for a single
/// build, while callers of other keys build at the same time.
type ResolvedBuilds = Mutex<BTreeMap<BuildKey, Arc<OnceLock<PathBuf>>>>;

/// Source inputs are stable for a test process. Resolve each repo/target/name
/// once, before later rig starts reuse the immutable content-addressed path.
pub(crate) fn build_binary(root: &Path, target: Option<&Path>, name: &str) -> PathBuf {
    static BUILDS: ResolvedBuilds = Mutex::new(BTreeMap::new());
    resolve_once(&BUILDS, root, target, name, |root, target, name| {
        // Separate repository/target pairs without depending on their directory names.
        let namespace = format!(
            "callosum-{:x}",
            Sha256::digest(format!("{}\0{}", root.display(), target.display()).as_bytes())
        );
        let revision = sibling_revision(root);
        // The cache stages ck-* artifacts before unlocking. Give unprefixed
        // fixtures (fake-aft-stub and aft) that prefix too, so a concurrent prune
        // cannot remove their build path before the execution copy is published.
        let cache_bin = if name.starts_with("ck-") {
            name.to_string()
        } else {
            format!("ck-{name}")
        };
        cached_sibling_binary(&namespace, &revision, &cache_bin, |staging| {
            checked_output(&mut sibling_build_command(root, target, name))
                .unwrap_or_else(|error| panic!("building {name} in {}: {error}", root.display()));
            assert_eq!(
                sibling_revision(root),
                revision,
                "sibling changed during build; retry with the new revision"
            );
            // Build in the caller's target directory to reuse incremental Cargo
            // outputs, then give the shared cache its own immutable artifact.
            // Use a cp child: a test spawning in parallel must not inherit an
            // open writable descriptor for the executable being published.
            let destination = staging.join("debug");
            std::fs::create_dir_all(&destination).expect("create staged debug directory");
            checked_output(
                Command::new("cp")
                    .arg(target.join("debug").join(name))
                    .arg(destination.join(&cache_bin)),
            )
            .expect("stage sibling build output");
        })
    })
}

fn sibling_build_command(root: &Path, target: &Path, name: &str) -> Command {
    let mut command = Command::new(env!("CARGO"));
    // Refuse a stale sibling lockfile instead of rewriting another checkout's Cargo.lock.
    command
        .current_dir(root)
        .args(["build", "--locked", "--bin", name])
        .env("CARGO_TARGET_DIR", target);
    command
}

fn resolve_once(
    builds: &ResolvedBuilds,
    root: &Path,
    target: Option<&Path>,
    name: &str,
    resolve: impl FnOnce(&Path, &Path, &str) -> PathBuf,
) -> PathBuf {
    let root = root
        .canonicalize()
        .expect("binary source repository exists");
    let target = target
        .map(|path| {
            if path.is_absolute() {
                path.to_path_buf()
            } else {
                root.join(path)
            }
        })
        .unwrap_or_else(|| root.join("target"));
    let target = target.canonicalize().unwrap_or(target);
    let key = (root.clone(), target.clone(), name.to_string());
    let slot = builds
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entry(key)
        .or_default()
        .clone();
    // A resolve that panics leaves the slot empty, so the next caller retries.
    slot.get_or_init(|| resolve(&root, &target, name)).clone()
}

/// Build a binary from `../subconscious`, whose `ck-subc` daemon hosts the
/// federation module, without allowing Cargo to rewrite that workspace's lockfile.
///
/// The build goes to `../subconscious/target` unless `CALLOSUM_SUBC_TARGET_DIR`
/// names another directory. A build server supplies the sibling read-only, so
/// its jobs point this at a directory inside callosum's own tree.
pub(crate) fn build_subc_binary(name: &str) -> PathBuf {
    let target = std::env::var_os("CALLOSUM_SUBC_TARGET_DIR").map(PathBuf::from);
    build_binary(&super::subconscious_root(), target.as_deref(), name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cortexkit_test_support::ScratchDir;
    // Unix file identity uses device/inode; Windows queries the native file ID.
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn binary_resolution_builds_once_per_process_key() {
        let dir = ScratchDir::new("binary-resolution");
        let builds = ResolvedBuilds::new(BTreeMap::new());
        let mut invocations = 0;
        let mut resolve = || {
            resolve_once(
                &builds,
                dir.path(),
                None,
                "ck-subc",
                |root, target, name| {
                    invocations += 1;
                    assert_eq!(root, dir.path().canonicalize().unwrap());
                    assert_eq!(target, root.join("target"));
                    assert_eq!(name, "ck-subc");
                    dir.path().join("ckdev-subc")
                },
            )
        };
        let first = resolve();
        let second = resolve();
        assert_eq!(invocations, 1, "the second resolve must not invoke cargo");
        assert_eq!(first, second);
    }

    #[test]
    fn binary_resolution_separates_repository_target_and_name() {
        let dir = ScratchDir::new("binary-resolution-keys");
        let builds = ResolvedBuilds::new(BTreeMap::new());
        let mut invocations = 0;
        for (repo, target, name) in [
            ("repo-a", "target-a", "fixture"),
            ("repo-a", "target-a", "fixture"),
            ("repo-b", "target-a", "fixture"),
            ("repo-a", "target-b", "fixture"),
            ("repo-a", "target-a", "other"),
        ] {
            let root = dir.path().join(repo);
            let target = dir.path().join(target);
            std::fs::create_dir_all(&root).unwrap();
            std::fs::create_dir_all(&target).unwrap();
            resolve_once(&builds, &root, Some(&target), name, |_, observed, _| {
                invocations += 1;
                assert_eq!(observed, target.canonicalize().unwrap());
                target.join("ckdev-fixture")
            });
        }
        assert_eq!(
            invocations, 4,
            "only identical build keys share a resolution"
        );
    }

    /// A slow build of one binary must not hold up the build of another: the
    /// daemon and the stub fixture are built by different rigs at once.
    #[test]
    fn binary_resolution_of_one_key_does_not_wait_for_another() {
        let dir = ScratchDir::new("binary-resolution-parallel");
        let builds = ResolvedBuilds::new(BTreeMap::new());
        let (other_started, started) = std::sync::mpsc::channel();
        let (builds, dir) = (&builds, &dir);
        std::thread::scope(|scope| {
            let slow = scope.spawn(move || {
                resolve_once(builds, dir.path(), None, "slow", |_, _, _| {
                    // Finishes only once the other key's build has begun,
                    // which a lock held across this build would prevent.
                    started
                        .recv_timeout(std::time::Duration::from_secs(10))
                        .expect("the other key's build waited for this one");
                    dir.path().join("ckdev-slow")
                })
            });
            // Let the slow build start first, so it is the one holding any lock.
            std::thread::sleep(std::time::Duration::from_millis(100));
            resolve_once(builds, dir.path(), None, "fast", |_, _, _| {
                other_started.send(()).unwrap();
                dir.path().join("ckdev-fast")
            });
            assert_eq!(slow.join().unwrap(), dir.path().join("ckdev-slow"));
        });
    }

    #[test]
    fn sibling_subc_build_is_locked_and_uses_the_requested_target() {
        let dir = ScratchDir::new("locked-subc-build");
        let target = dir.path().join("target");
        let command = sibling_build_command(dir.path(), &target, "ck-subc");
        assert_eq!(command.get_current_dir(), Some(dir.path()));
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            ["build", "--locked", "--bin", "ck-subc"],
            "sibling ck-subc builds must use --locked"
        );
        assert!(command
            .get_envs()
            .any(|(key, value)| key == "CARGO_TARGET_DIR" && value == Some(target.as_os_str())));
    }

    fn publication_temp_root() -> PathBuf {
        // macOS publication uses /tmp rather than the per-user TMPDIR, which
        // would add execution assessment delays. Other Unix hosts publish under
        // an absolute TMPDIR when one is set (a build server gives each job its
        // own), else /tmp. Windows uses its native temp root.
        #[cfg(target_os = "macos")]
        let temp_root = PathBuf::from("/tmp");
        #[cfg(all(unix, not(target_os = "macos")))]
        let temp_root = std::env::var_os("TMPDIR")
            .map(PathBuf::from)
            .filter(|path| path.is_absolute() && path.is_dir())
            .unwrap_or_else(|| PathBuf::from("/tmp"));
        #[cfg(windows)]
        let temp_root = std::env::temp_dir();
        temp_root
    }

    #[test]
    fn rig_binary_is_a_tmp_copy_not_a_cargo_hard_link() {
        // ckdev_callosum gives the daemon rig the executable it supervises and
        // runs CLI commands with. cortexkit-test-support should hand back a
        // copy of Cargo's build output under the platform's publication temp
        // root. This tests the path the rig
        // really uses, so a later edit that skips the shared helper and runs
        // Cargo's output directly fails here. Testing the shared helper alone
        // with a fixture binary would not catch that.
        let program = super::super::ckdev_callosum();
        let temp_root = publication_temp_root();
        assert!(
            program.starts_with(&temp_root),
            "rig binaries must execute under the publication temp root {}: {}",
            temp_root.display(),
            program.display()
        );
        assert!(program
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .starts_with(DEV_PREFIX));
        let source = Path::new(env!("CARGO_BIN_EXE_ck-callosum"));
        #[cfg(unix)]
        {
            let built = std::fs::metadata(source).unwrap();
            let copy = std::fs::metadata(&program).unwrap();
            assert_ne!(
                (built.dev(), built.ino()),
                (copy.dev(), copy.ino()),
                "rig executable must be a copy, not a hard link to Cargo's output"
            );
        }
        #[cfg(windows)]
        assert_ne!(
            windows_file_identity(source),
            windows_file_identity(&program),
            "rig executable must be a copy, not a hard link to Cargo's output"
        );
        let dir = ScratchDir::new("rig-binary-keygen");
        let key = dir.path().join("key.json");
        checked_output(
            cortexkit_test_support::dev_command(&program)
                .arg("keygen")
                .arg(&key),
        )
        .expect("spawn the rig's development executable");
        assert!(key.is_file(), "the spawned executable must generate a key");
    }

    // Stable std metadata does not expose Windows file identity. The native
    // fsutil query reads it without changing either executable. File IDs are
    // volume-local, so include the canonical drive root in the comparison.
    #[cfg(windows)]
    fn windows_file_identity(path: &Path) -> (std::ffi::OsString, String) {
        let canonical = path.canonicalize().unwrap();
        let drive = canonical
            .components()
            .next()
            .unwrap()
            .as_os_str()
            .to_owned();
        let output = checked_output(
            Command::new("fsutil")
                .args(["file", "queryfileid"])
                .arg(path),
        )
        .expect("query the executable's Windows file ID");
        let output = String::from_utf8(output.stdout).unwrap();
        let id = output
            .split_whitespace()
            .find(|word| {
                word.starts_with("0x")
                    && word.len() > 2
                    && word[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
            })
            .expect("fsutil must report a hexadecimal file ID")
            .to_owned();
        (drive, id)
    }

    #[cfg(windows)]
    #[test]
    fn windows_file_identity_distinguishes_copies_from_hard_links() {
        let dir = ScratchDir::new("windows-file-identity");
        let source = dir.path().join("source");
        let linked = dir.path().join("linked");
        let copied = dir.path().join("copied");
        std::fs::write(&source, b"file identity fixture").unwrap();
        std::fs::hard_link(&source, &linked).unwrap();
        std::fs::copy(&source, &copied).unwrap();
        assert_eq!(
            windows_file_identity(&source),
            windows_file_identity(&linked)
        );
        assert_ne!(
            windows_file_identity(&source),
            windows_file_identity(&copied)
        );
    }

    #[test]
    #[ignore = "builds the sibling subconscious repo"]
    fn binary_cache_real_build_reuses_path() {
        let first = ckdev_binary(super::super::build_subc_binary("fake-aft-stub"));
        let second = ckdev_binary(super::super::build_subc_binary("fake-aft-stub"));
        assert_eq!(first, second);
        assert_eq!(first.file_name().unwrap(), "ckdev-fake-aft-stub");
        let temp_root = publication_temp_root();
        assert!(
            first.starts_with(&temp_root),
            "rig binaries must execute under the publication temp root {}: {}",
            temp_root.display(),
            first.display()
        );
    }
}

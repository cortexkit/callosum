//! Stamp source and dependency provenance into the module binary.
//!
//! Git metadata is read directly so builds do not depend on a `git` executable.
//! When tree cleanliness cannot be established from repository files alone, the
//! build records that it was not derived rather than claiming a clean checkout.

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
struct HeadResolution {
    revision: String,
    head_path: PathBuf,
    ref_path: Option<PathBuf>,
}

fn main() {
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let lock_path = workspace_lock_path(&manifest_dir).expect("workspace Cargo.lock must exist");
    let dot_git = find_dot_git(&manifest_dir);
    let head = dot_git.as_deref().and_then(resolve_head);

    if let Some(git_dir) = dot_git.as_deref().and_then(resolve_git_dir) {
        println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
    }
    if let Some(ref_path) = head
        .as_ref()
        .and_then(|resolution| resolution.ref_path.as_deref())
    {
        println!("cargo:rerun-if-changed={}", ref_path.display());
    }
    println!("cargo:rerun-if-changed={}", lock_path.display());
    let root = workspace_root(&lock_path);
    let inputs = binary_inputs(&root);
    for input in &inputs {
        let path = root.join(input);
        if path.exists() {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }

    println!(
        "cargo:rustc-env=CK_CALLOSUM_BUILD_GIT_SHA={}",
        head.as_ref()
            .map_or("", |resolution| resolution.revision.as_str())
    );
    // `clean` means the binary's source inputs match the commit, not that tests
    // or documentation are unchanged. Watch and query the same production
    // inputs, including manifests and build scripts, so a source edit cannot
    // leave a stale clean stamp. Git compares both staged and unstaged changes;
    // an unavailable Git answer is unknown, never a guessed clean checkout.
    let tree_state = match dot_git.as_deref() {
        None => "no_git_dir",
        Some(_) => {
            if let Some(git_dir) = dot_git.as_deref().and_then(resolve_git_dir) {
                println!("cargo:rerun-if-changed={}", git_dir.join("index").display());
            }
            match git_tree_state(&root, &inputs) {
                Some(true) => "clean",
                Some(false) => "dirty",
                None => "unknown",
            }
        }
    };
    println!("cargo:rustc-env=CK_CALLOSUM_BUILD_TREE_STATE={tree_state}");
    println!(
        "cargo:rustc-env=CK_CALLOSUM_BUILD_LOCK_DIGEST={}",
        lock_digest(&lock_path).expect("workspace Cargo.lock must be readable")
    );
}

fn workspace_root(lock_path: &Path) -> PathBuf {
    lock_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Production inputs for the workspace's crates. Integration tests live outside
/// `src` and do not affect the deployed binary's provenance.
fn binary_inputs(root: &Path) -> Vec<PathBuf> {
    let mut inputs = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from(".cargo/config.toml"),
    ];
    let mut crates: Vec<_> = std::fs::read_dir(root.join("crates"))
        .expect("workspace crates directory must be readable")
        .map(|entry| {
            entry
                .expect("crate directory entry must be readable")
                .path()
        })
        .filter(|path| path.join("Cargo.toml").is_file())
        .collect();
    crates.sort();
    for directory in crates {
        let directory = directory.strip_prefix(root).expect("crate is in workspace");
        for input in ["src", "build.rs", "Cargo.toml"] {
            inputs.push(directory.join(input));
        }
    }
    inputs
}

/// `Some(true)` when the production inputs match HEAD, `Some(false)` when they
/// differ, `None` when Git cannot answer. Plain `git status` may rewrite
/// `.git/index` to refresh its cached file stats; `--no-optional-locks` stops
/// that. Cargo reruns this script when the index's mtime changes, so a
/// rewrite here would trigger a rebuild on every build.
fn git_tree_state(root: &Path, inputs: &[PathBuf]) -> Option<bool> {
    let output = std::process::Command::new("git")
        .args([
            "--no-optional-locks",
            "status",
            "--porcelain",
            "--untracked-files=no",
            "--",
        ])
        .args(inputs)
        .current_dir(root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    if !output.stdout.is_empty() {
        return Some(false);
    }
    // New source files can enter the binary before they are added to the index.
    // Include ignored files too: ignore rules do not prevent Rust from reading
    // a module or build script, so those files must not produce a clean claim.
    let untracked = std::process::Command::new("git")
        .args(["--no-optional-locks", "ls-files", "--others", "--"])
        .args(inputs)
        .current_dir(root)
        .output()
        .ok()?;
    untracked
        .status
        .success()
        .then_some(untracked.stdout.is_empty())
}

fn workspace_lock_path(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|directory| directory.join("Cargo.lock"))
        .find(|candidate| candidate.is_file())
}

fn find_dot_git(start: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .map(|directory| directory.join(".git"))
        .find(|candidate| candidate.exists())
}

fn resolve_git_dir(dot_git: &Path) -> Option<PathBuf> {
    if dot_git.is_dir() {
        return Some(dot_git.to_path_buf());
    }
    let marker = std::fs::read_to_string(dot_git).ok()?;
    let target = marker.trim().strip_prefix("gitdir:")?.trim();
    let target = PathBuf::from(target);
    if target.is_absolute() {
        Some(target)
    } else {
        Some(dot_git.parent()?.join(target))
    }
}

fn common_git_dir(git_dir: &Path) -> PathBuf {
    let Some(common) = std::fs::read_to_string(git_dir.join("commondir"))
        .ok()
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    else {
        return git_dir.to_path_buf();
    };
    let common = PathBuf::from(common);
    let candidate = if common.is_absolute() {
        common
    } else {
        git_dir.join(common)
    };
    candidate.canonicalize().unwrap_or(candidate)
}

/// Resolve HEAD from a `.git` directory or worktree `gitdir:` file.
fn resolve_head(dot_git: &Path) -> Option<HeadResolution> {
    let git_dir = resolve_git_dir(dot_git)?;
    let head_path = git_dir.join("HEAD");
    let head = std::fs::read_to_string(&head_path).ok()?;
    let head = head.trim();

    let Some(reference) = head.strip_prefix("ref: ").map(str::trim) else {
        return Some(HeadResolution {
            revision: canonical_sha(head)?,
            head_path,
            ref_path: None,
        });
    };

    let common_dir = common_git_dir(&git_dir);
    for ref_path in [git_dir.join(reference), common_dir.join(reference)] {
        if let Some(revision) = read_sha(&ref_path) {
            return Some(HeadResolution {
                revision,
                head_path,
                ref_path: Some(ref_path),
            });
        }
    }

    for packed_path in [git_dir.join("packed-refs"), common_dir.join("packed-refs")] {
        if let Some(revision) = packed_ref(&packed_path, reference) {
            return Some(HeadResolution {
                revision,
                head_path,
                ref_path: Some(packed_path),
            });
        }
    }
    None
}

fn packed_ref(path: &Path, reference: &str) -> Option<String> {
    let packed = std::fs::read_to_string(path).ok()?;
    packed.lines().find_map(|line| {
        let mut fields = line.split_whitespace();
        let revision = fields.next()?;
        let name = fields.next()?;
        (name == reference)
            .then(|| canonical_sha(revision))
            .flatten()
    })
}

fn read_sha(path: &Path) -> Option<String> {
    canonical_sha(std::fs::read_to_string(path).ok()?.trim())
}

fn canonical_sha(value: &str) -> Option<String> {
    (value.len() == 40
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
    .then(|| value.to_string())
}

fn lock_digest(lock_path: &Path) -> Option<String> {
    let bytes = std::fs::read(lock_path).ok()?;
    Some(format!("{:x}", Sha256::digest(bytes)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const LOOSE_SHA: &str = "1111111111111111111111111111111111111111";
    const PACKED_SHA: &str = "2222222222222222222222222222222222222222";
    const WORKTREE_SHA: &str = "3333333333333333333333333333333333333333";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQUENCE: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "callosum-build-{tag}-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn git(root: &Path, args: &[&str]) {
        let output = std::process::Command::new("git")
            .args(args)
            .current_dir(root)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn repository() -> (TempDir, Vec<PathBuf>) {
        let root = TempDir::new("inputs");
        std::fs::create_dir_all(root.0.join(".cargo")).unwrap();
        std::fs::create_dir_all(root.0.join("crates/example/src")).unwrap();
        std::fs::create_dir_all(root.0.join("crates/example/tests")).unwrap();
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            "crates/example/Cargo.toml",
            "crates/example/build.rs",
            "crates/example/src/lib.rs",
            "crates/example/tests/integration.rs",
        ] {
            std::fs::write(root.0.join(path), "baseline\n").unwrap();
        }
        git(&root.0, &["init", "-q"]);
        git(&root.0, &["add", "."]);
        git(
            &root.0,
            &[
                "-c",
                "user.name=Build Test",
                "-c",
                "user.email=build@example.invalid",
                "commit",
                "-qm",
                "baseline",
            ],
        );
        let inputs = binary_inputs(&root.0);
        (root, inputs)
    }

    #[test]
    fn binary_cleanliness_excludes_integration_tests_but_covers_all_inputs() {
        let (root, inputs) = repository();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
        std::fs::write(
            root.0.join("crates/example/tests/integration.rs"),
            "changed",
        )
        .unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
        git(&root.0, &["add", "crates/example/tests"]);
        assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
        for path in [
            "Cargo.toml",
            "Cargo.lock",
            ".cargo/config.toml",
            "crates/example/Cargo.toml",
            "crates/example/build.rs",
            "crates/example/src/lib.rs",
        ] {
            std::fs::write(root.0.join(path), "changed").unwrap();
            assert_eq!(
                git_tree_state(&root.0, &inputs),
                Some(false),
                "unstaged {path}"
            );
            git(&root.0, &["add", path]);
            assert_eq!(
                git_tree_state(&root.0, &inputs),
                Some(false),
                "staged {path}"
            );
            git(&root.0, &["reset", "-q", "HEAD", "--", path]);
            git(&root.0, &["checkout", "--", path]);
            assert_eq!(
                git_tree_state(&root.0, &inputs),
                Some(true),
                "restored {path}"
            );
        }
        std::fs::remove_file(root.0.join("crates/example/src/lib.rs")).unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(false));
    }

    #[test]
    fn binary_cleanliness_includes_untracked_and_ignored_source() {
        let (root, inputs) = repository();
        std::fs::write(root.0.join(".gitignore"), "new.rs\n").unwrap();
        let source = root.0.join("crates/example/src/new.rs");
        std::fs::write(&source, "new module").unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(false));
        std::fs::remove_file(source).unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
        std::fs::write(root.0.join("crates/example/src/other.rs"), "new module").unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(false));
    }

    #[test]
    fn binary_cleanliness_does_not_refresh_the_index() {
        let (root, inputs) = repository();
        let index = root.0.join(".git/index");
        let before = std::fs::metadata(&index).unwrap().modified().unwrap();
        // Make the stat cache stale without changing source bytes.
        // Windows needs write access to set file times. Do not truncate or
        // rewrite the source: only its stat cache should become stale.
        std::fs::OpenOptions::new()
            .write(true)
            .open(root.0.join("crates/example/src/lib.rs"))
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1))
            .unwrap();
        assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
        assert_eq!(
            std::fs::metadata(index).unwrap().modified().unwrap(),
            before
        );
    }

    #[test]
    fn binary_cleanliness_returns_unknown_on_git_failure() {
        let root = TempDir::new("not-a-repository");
        // Stop Git walking into an enclosing checkout when TMPDIR is inside it.
        std::fs::write(root.0.join(".git"), "invalid git directory marker\n").unwrap();
        assert_eq!(
            git_tree_state(&root.0, &[PathBuf::from("Cargo.toml")]),
            None
        );
    }

    #[test]
    fn resolve_head_reads_loose_ref() {
        let root = TempDir::new("loose");
        let dot_git = root.0.join(".git");
        std::fs::create_dir_all(dot_git.join("refs/heads")).unwrap();
        std::fs::write(dot_git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dot_git.join("refs/heads/main"), format!("{LOOSE_SHA}\n")).unwrap();

        let resolved = resolve_head(&dot_git).unwrap();
        assert_eq!(resolved.revision, LOOSE_SHA);
        assert_eq!(resolved.ref_path, Some(dot_git.join("refs/heads/main")));
    }

    #[test]
    fn resolve_head_reads_packed_refs() {
        let root = TempDir::new("packed");
        let dot_git = root.0.join(".git");
        std::fs::create_dir_all(&dot_git).unwrap();
        std::fs::write(dot_git.join("HEAD"), "ref: refs/heads/release\n").unwrap();
        std::fs::write(
            dot_git.join("packed-refs"),
            format!("# pack-refs with: peeled fully-peeled\n{PACKED_SHA} refs/heads/release\n"),
        )
        .unwrap();

        let resolved = resolve_head(&dot_git).unwrap();
        assert_eq!(resolved.revision, PACKED_SHA);
        assert_eq!(resolved.ref_path, Some(dot_git.join("packed-refs")));
    }

    #[test]
    fn resolve_head_follows_worktree_gitdir_file() {
        let root = TempDir::new("worktree");
        let worktree = root.0.join("checkout");
        let common = root.0.join("repository.git");
        let git_dir = common.join("worktrees/checkout");
        std::fs::create_dir_all(&worktree).unwrap();
        std::fs::create_dir_all(common.join("refs/heads")).unwrap();
        std::fs::create_dir_all(&git_dir).unwrap();
        std::fs::write(
            worktree.join(".git"),
            "gitdir: ../repository.git/worktrees/checkout\n",
        )
        .unwrap();
        std::fs::write(git_dir.join("HEAD"), "ref: refs/heads/topic\n").unwrap();
        std::fs::write(git_dir.join("commondir"), "../..\n").unwrap();
        std::fs::write(common.join("refs/heads/topic"), format!("{WORKTREE_SHA}\n")).unwrap();

        let resolved = resolve_head(&worktree.join(".git")).unwrap();
        assert_eq!(resolved.revision, WORKTREE_SHA);
        assert_eq!(
            resolved.ref_path,
            Some(common.canonicalize().unwrap().join("refs/heads/topic"))
        );
    }
}

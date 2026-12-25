//! Stamp source and dependency provenance into the module binary.
//!
//! Git metadata is read directly so builds do not depend on a `git` executable.
//! When tree cleanliness cannot be established from repository files alone, the
//! build records that it was not derived rather than claiming a clean checkout.

use std::path::{Path, PathBuf};

use cortexkit_windows_program_info::{embed, module_name, Program};
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
struct HeadResolution {
    revision: String,
    head_path: PathBuf,
    ref_path: Option<PathBuf>,
}

fn main() {
    // What Windows shows for the program: its name, version and icon.
    embed(&Program {
        file: "ck-callosum",
        description: module_name("callosum"),
        version: env!("CARGO_PKG_VERSION"),
    });
    let manifest_dir =
        PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("Cargo sets CARGO_MANIFEST_DIR"));
    let lock_path = workspace_lock_path(&manifest_dir).expect("workspace Cargo.lock must exist");
    let root = workspace_root(&lock_path);
    let dot_git = find_dot_git(&manifest_dir, &root);
    let git_dir = dot_git.as_deref().and_then(resolve_git_dir);
    let head = dot_git.as_deref().and_then(resolve_head).or_else(|| {
        git_dir
            .as_deref()
            .and_then(|git_dir| head_from_git(&root, git_dir))
    });

    if let Some(git_dir) = git_dir.as_deref() {
        for path in git_watch_paths(git_dir, head.as_ref()) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
    println!("cargo:rerun-if-changed={}", lock_path.display());
    let inputs = binary_inputs(&root);
    for input in &inputs {
        if let Some(path) = input_watch_path(&root, input) {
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
        Some(_) => match git_tree_state(&root, &inputs) {
            Some(true) => "clean",
            Some(false) => "dirty",
            None => "unknown",
        },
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

/// Files outside any crate's `src` that production code reads at compile time
/// through `include_str!`/`include_bytes!`, relative to the workspace root.
/// Editing one changes the binary as much as editing `src` does.
const PRODUCTION_INCLUDES: &[&str] = &[
    // The pairing word list, read by fed-core's `pairing` module.
    "crates/fed-core/data/bip39-english.txt",
    // Apple's App Attestation root, read by fed-core's `app_attest` module.
    "crates/fed-core/data/apple-app-attestation-root-ca.der",
];

/// Production inputs for the workspace's crates. Integration tests live outside
/// `src` and do not affect the deployed binary's provenance.
fn binary_inputs(root: &Path) -> Vec<PathBuf> {
    let mut inputs = vec![
        PathBuf::from("Cargo.toml"),
        PathBuf::from("Cargo.lock"),
        PathBuf::from(".cargo/config.toml"),
    ];
    inputs.extend(PRODUCTION_INCLUDES.iter().map(PathBuf::from));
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

/// The path to watch for one production input, relative to `root`.
///
/// An input that exists is watched itself. Cargo reruns a build script on
/// every build while a watched path is missing, so a missing optional input
/// (a crate without `build.rs`, for example) is not watched directly; its
/// nearest existing parent directory is, so creating the file reruns this
/// script. Cargo watches a directory by scanning everything under it, so the
/// workspace root is never watched this way: `target/` is under it, and every
/// build would rerun the script. A missing input whose only existing parent
/// is the root is therefore not watched until a later rerun finds it.
fn input_watch_path(root: &Path, input: &Path) -> Option<PathBuf> {
    let path = root.join(input);
    if path.exists() {
        return Some(path);
    }
    input
        .ancestors()
        .skip(1)
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(|parent| root.join(parent))
        .find(|parent| parent.is_dir())
}

/// The Git files whose change means the stamped commit may be stale.
///
/// HEAD and the file its branch was read from cover a checkout and a commit
/// on a loose branch. A commit on a branch that was read from `packed-refs`
/// writes a new loose ref file instead, which did not exist to be watched,
/// so the HEAD reflog is watched too: Git appends to it on every commit,
/// checkout and reset in this working tree. The index is watched only when
/// there is no reflog, because tools rewrite it constantly (any `git status`
/// may refresh it), and each rewrite would rerun this script and rebuild the
/// crate.
fn git_watch_paths(git_dir: &Path, head: Option<&HeadResolution>) -> Vec<PathBuf> {
    let mut paths = vec![git_dir.join("HEAD")];
    if let Some(ref_path) = head.and_then(|resolution| resolution.ref_path.clone()) {
        paths.push(ref_path);
    }
    let reflog = git_dir.join("logs").join("HEAD");
    if reflog.is_file() {
        paths.push(reflog);
    } else {
        paths.push(git_dir.join("index"));
    }
    paths
}

/// Ask Git for HEAD's commit when reading the repository files directly did
/// not resolve it, as with a ref stored in a format this script does not
/// read (a symbolic ref chain, or the reftable format).
fn head_from_git(root: &Path, git_dir: &Path) -> Option<HeadResolution> {
    let output = std::process::Command::new("git")
        .args(["--no-optional-locks", "rev-parse", "--verify", "-q", "HEAD"])
        .current_dir(root)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let revision = canonical_sha(std::str::from_utf8(&output.stdout).ok()?.trim())?;
    Some(HeadResolution {
        revision,
        head_path: git_dir.join("HEAD"),
        ref_path: None,
    })
}

/// `Some(true)` when the production inputs match HEAD, `Some(false)` when they
/// differ, `None` when Git cannot answer. Plain `git status` may rewrite
/// `.git/index` to refresh its cached file stats; `--no-optional-locks` stops
/// that. A rewrite of the index would also rerun this script wherever the
/// index is watched (see `git_watch_paths`), and so rebuild the crate.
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

/// The `.git` of the checkout that holds the workspace. The search stops at
/// the workspace root: a `.git` above it belongs to some other repository
/// (a home directory kept in Git, say), whose commit says nothing about this
/// source.
fn find_dot_git(start: &Path, root: &Path) -> Option<PathBuf> {
    start
        .ancestors()
        .take_while(|directory| directory.starts_with(root))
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

/// A full lowercase SHA-1 commit id. A SHA-256 repository's 64-character ids
/// are refused on purpose: subc's manifest provenance accepts only the
/// 40-character form, and the module would refuse to start with any other.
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
        for include in PRODUCTION_INCLUDES {
            let path = root.0.join(include);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, "baseline\n").unwrap();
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

    fn git_output(root: &Path, args: &[&str]) -> String {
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
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    }

    #[test]
    fn an_edited_production_include_dirties_the_tree() {
        let (root, inputs) = repository();
        for include in PRODUCTION_INCLUDES {
            assert!(
                inputs.contains(&PathBuf::from(include)),
                "{include} is not a binary input"
            );
            assert_eq!(git_tree_state(&root.0, &inputs), Some(true));
            std::fs::write(root.0.join(include), "changed").unwrap();
            assert_eq!(
                git_tree_state(&root.0, &inputs),
                Some(false),
                "an edit to {include} left the tree clean"
            );
            git(&root.0, &["checkout", "--", include]);
        }
    }

    /// Each listed file really is read by production code from that path, so
    /// moving either the file or its include turns this red.
    #[test]
    fn production_includes_match_the_listed_paths() {
        let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let root = crate_dir.parent().unwrap().parent().unwrap();
        for (include, reader, form) in [
            (
                "crates/fed-core/data/bip39-english.txt",
                "crates/fed-core/src/pairing/mod.rs",
                "include_str!(\"../../data/bip39-english.txt\")",
            ),
            (
                "crates/fed-core/data/apple-app-attestation-root-ca.der",
                "crates/fed-core/src/app_attest.rs",
                "include_bytes!(\"../data/apple-app-attestation-root-ca.der\")",
            ),
        ] {
            assert!(PRODUCTION_INCLUDES.contains(&include));
            assert!(root.join(include).is_file());
            let source = std::fs::read_to_string(root.join(reader)).expect("reader is readable");
            assert!(
                source.contains(form),
                "{reader} no longer includes {include}"
            );
        }
    }

    #[test]
    fn a_missing_input_is_watched_through_its_nearest_parent_below_the_root() {
        let root = TempDir::new("watch-missing");
        std::fs::create_dir_all(root.0.join("crates/example/src")).unwrap();
        std::fs::write(root.0.join("crates/example/src/lib.rs"), "").unwrap();

        assert_eq!(
            input_watch_path(&root.0, Path::new("crates/example/src")),
            Some(root.0.join("crates/example/src")),
            "an existing input is watched itself"
        );
        assert_eq!(
            input_watch_path(&root.0, Path::new("crates/example/build.rs")),
            Some(root.0.join("crates/example")),
            "a missing build script is watched through its crate directory"
        );
        assert_eq!(
            input_watch_path(&root.0, Path::new(".cargo/config.toml")),
            None,
            "the workspace root is never watched"
        );
        std::fs::create_dir_all(root.0.join(".cargo")).unwrap();
        assert_eq!(
            input_watch_path(&root.0, Path::new(".cargo/config.toml")),
            Some(root.0.join(".cargo")),
        );
    }

    #[test]
    fn the_reflog_is_watched_instead_of_the_index() {
        let root = TempDir::new("watch-git");
        let git_dir = root.0.join(".git");
        std::fs::create_dir_all(&git_dir).unwrap();
        let packed = HeadResolution {
            revision: PACKED_SHA.to_string(),
            head_path: git_dir.join("HEAD"),
            ref_path: Some(git_dir.join("packed-refs")),
        };

        // Without a reflog the index is the only file a commit on a packed
        // branch is sure to touch, so it stays watched.
        assert_eq!(
            git_watch_paths(&git_dir, Some(&packed)),
            [
                git_dir.join("HEAD"),
                git_dir.join("packed-refs"),
                git_dir.join("index"),
            ]
        );

        std::fs::create_dir_all(git_dir.join("logs")).unwrap();
        std::fs::write(git_dir.join("logs/HEAD"), "").unwrap();
        assert_eq!(
            git_watch_paths(&git_dir, Some(&packed)),
            [
                git_dir.join("HEAD"),
                git_dir.join("packed-refs"),
                git_dir.join("logs/HEAD"),
            ]
        );
        assert_eq!(
            git_watch_paths(&git_dir, None),
            [git_dir.join("HEAD"), git_dir.join("logs/HEAD")]
        );
    }

    #[test]
    fn a_commit_on_a_packed_branch_appends_to_the_watched_reflog() {
        let (root, _) = repository();
        git(&root.0, &["pack-refs", "--all"]);
        let dot_git = root.0.join(".git");
        let head = resolve_head(&dot_git).unwrap();
        assert_eq!(head.ref_path, Some(dot_git.join("packed-refs")));
        let watched = git_watch_paths(&dot_git, Some(&head));
        let reflog = dot_git.join("logs/HEAD");
        assert!(watched.contains(&reflog), "{watched:?}");

        let before = std::fs::read(&reflog).unwrap();
        std::fs::write(root.0.join("Cargo.toml"), "next\n").unwrap();
        git(&root.0, &["add", "Cargo.toml"]);
        git(
            &root.0,
            &[
                "-c",
                "user.name=Build Test",
                "-c",
                "user.email=build@example.invalid",
                "commit",
                "-qm",
                "next",
            ],
        );
        assert_ne!(
            std::fs::read(&reflog).unwrap(),
            before,
            "the commit did not touch any watched Git file"
        );
        assert_ne!(resolve_head(&dot_git).unwrap().revision, head.revision);
    }

    #[test]
    fn the_git_search_stops_at_the_workspace_root() {
        let outer = TempDir::new("enclosing-repository");
        std::fs::create_dir_all(outer.0.join(".git")).unwrap();
        let root = outer.0.join("workspace");
        let crate_dir = root.join("crates/example");
        std::fs::create_dir_all(&crate_dir).unwrap();

        assert_eq!(
            find_dot_git(&crate_dir, &root),
            None,
            "a .git above the workspace belongs to another repository"
        );
        std::fs::create_dir_all(root.join(".git")).unwrap();
        assert_eq!(find_dot_git(&crate_dir, &root), Some(root.join(".git")));
    }

    #[test]
    fn git_resolves_a_head_the_file_reader_cannot() {
        let (root, _) = repository();
        git(&root.0, &["branch", "-M", "main"]);
        // HEAD -> alias -> main: the alias file holds another `ref:` line,
        // which the direct reader does not follow.
        git(
            &root.0,
            &["symbolic-ref", "refs/heads/alias", "refs/heads/main"],
        );
        git(&root.0, &["symbolic-ref", "HEAD", "refs/heads/alias"]);
        let dot_git = root.0.join(".git");
        assert_eq!(resolve_head(&dot_git), None);

        let resolved = head_from_git(&root.0, &dot_git).expect("git resolves HEAD");
        assert_eq!(
            resolved.revision,
            git_output(&root.0, &["rev-parse", "main"])
        );
        assert_eq!(resolved.ref_path, None);
    }

    #[test]
    fn only_a_full_sha1_commit_id_is_stamped() {
        assert_eq!(canonical_sha(LOOSE_SHA), Some(LOOSE_SHA.to_string()));
        assert_eq!(canonical_sha(&"a".repeat(64)), None);
        assert_eq!(canonical_sha(&"A".repeat(40)), None);
        assert_eq!(canonical_sha(&"a".repeat(39)), None);
    }
}

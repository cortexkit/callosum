# Worker rules

These are standing rules for callosum workers. What's listed under "Pre-approved"
needs no question. Everything under "Ask first" does.

## Where things run

- **Every cargo command runs on the Linux build server:** `runon: "linux,4c"` for
  filtered test runs, lint and formatting. Set `workdir` to your checkout and
  never `cd` inside the remote command, since an absolute Mac path doesn't exist
  there.
- **For the library tests of `fed-runtime`, use `runon: "linux,4c,14gb"` and put
  `CARGO_PROFILE_DEV_DEBUG=0 CARGO_PROFILE_TEST_DEBUG=0 CARGO_BUILD_JOBS=2` in
  front of `cargo test`.** The compiler alone needs more than 12 GB for them, even
  without debug information. Give the job 50 minutes, and put all tests that you
  need into one job, so that it compiles once.
- **Never run cargo on the Mac.** The only exception is macOS-only code
  (`cfg(target_os = "macos")`), and that needs asking first.
- **If the build server refuses a job before it starts, retry it.** A refusal
  means the job never ran.
- Don't set your own `CARGO_TARGET_DIR`; a fresh target forces a cold build.
- **Linux jobs can't change tracked files** ("Operation not permitted"). Run
  cargo with `--locked` and `cargo fmt --check`, and name regenerated vector
  files in `return_paths` instead of writing them in the job.
- **To format, run `rustfmt --edition 2021` locally on the Rust files you
  touched.** That's the one tool you may run on the Mac: it reads the repo's
  rustfmt config and builds nothing. Then `cargo fmt --check` on Linux is the gate.
- **The daemon end-to-end suites need the subconscious sibling,** and the head runs
  them. Don't run them yourself unless the brief asks you to.

## Gate before you deliver

1. **After your last edit:** run `cargo fmt --check` and
   `cargo clippy --locked --workspace --all-targets -- -D warnings`.
2. **Run only the tests for what you changed:** filter by module or test name
   (`cargo test --locked -p <crate> --lib <filter>`). `ck-callosum` is made of
   `fed-base`, `fed-store`, `fed-runtime` and `fed-module`; a filter that matches no
   test in the crate you name passes, too. Never run a whole crate
   suite, `scripts/quick-check.sh` or `scripts/local-gates.sh`: the head runs the
   full suite once over a merged batch. If a filtered run takes longer than about
   15 minutes, the filter is too broad. One exception: a change to a `subc-*`
   crate version changes what the test rigs' scripted daemons must answer, so
   after it run `cargo test --locked -p fed-runtime --lib` once in full, under an
   outer `timeout 1200`, and report the result.
   Also run the source guards once, with every change; the filtered tests don't
   include them:
   `cargo test --locked -p fed-module --test it -- guards launch_nonce source_scan`.
   `cargo test --locked -p fed-runtime --lib -- logger_name_tests source_tree_has_no doctor_manifest_is_fresh poisoned_locks raw_network_write`.
   Add `fed_cli` to the first list when you change a command, its help, or a table
   that a trust backup carries (`TRUST_TABLES`): those tests start the real
   program and aren't part of the library's.
3. **A failure that looks unrelated:** rerun that one test by name, and on the base
   commit if you need to show it predates you. Never rerun a suite to check.
4. **For a bug fix, show the new test failing once without the fix.** Say how.
   Make that edit in your checkout before you submit the job, never inside the
   remote command: Linux jobs can't write tracked files, so an edit there fails
   and the test runs against the fix, which looks like a pass.
5. **Commit, and deliver with an item → test list.** Name anything you didn't run.

## Writing a test

- **Before you add a test, look for the one that already calls this function,** and
  add a row to it. A new test for each changed value costs a store and seconds in
  every run.
- **A test that something is refused also shows the same call going through,** with
  exactly one thing different, and names the error code. Otherwise it can pass
  because something else refused the call.
- **A case function runs in one test only.** If the test of the published samples
  runs it, it needs no test of its own.

## Pre-approved, don't ask

- **Fixtures for a type you changed:** add the new field to struct literals and
  test fixtures outside your fence. List the files in your report.
- **Tests your change deliberately makes wrong:** update an existing test whose
  assertion your change invalidates, and explain the old and new contract in the
  commit message.
- **Wait for something that should happen:** a test wait for a positive outcome
  is a 30 s hang guard. Waits that check something does NOT happen stay short.
  Paused-clock durations are simulated time; leave them alone.
- **New files:** the code scanners find every file under `src/` by themselves and
  tell from the `mod` declaration whether only tests compile it. Add a test-only
  name to a structural guard's allowlist with a one-line reason.
- **Reports and inventories:** write them under `.cortexkit/internal-docs/`,
  uncommitted.
- **Test vectors generated from production code:** publish them as a NEW version.
  Never edit the files of a published tag. Update `SHA256SUMS` and the pin in
  `test-vectors/scan-vendored-ids.py`.
- **Sibling repositories:** read them, read-only.
- **Tests beside fenced code:** add tests to the existing test file of a module
  you're fenced to edit (`foo_tests.rs` next to `foo.rs`), even when the test
  file isn't in your fence. List it in your report.
- **One-field plumbing for a new field:** pass a field your slice adds through
  the production struct literal or constructor outside your fence that must carry
  it, with nothing else changed there. List the file and line in your report.

## Ask first

- **The wire contract:** any change in `docs/fed-wire.md`, `docs/rdv-wire.md` or
  `docs/push-wire.md` beyond documenting exactly what your brief asked you to build.
- **The store schema:** a migration the brief didn't ask for. Never edit a shipped
  migration.
- **Dependencies:** a version bump or a `Cargo.lock` change the brief didn't name.
- **Weakening a test:** removing or loosening an assertion, `#[ignore]`, a retry,
  or a longer absence wait.
- **Security boundaries:** caller checks, the never-federate list, exposure,
  pairing, trust, the vault gates.
- **This computer's live state:** `~/.config/cortexkit`, the live store, the
  running daemon, anything under `/Volumes`.
- **Tracked files under `.cortexkit/`:** commit only this file and, when your brief asks for a note, `release-notes/`.

## Source size

Hand-written source files stay under 5,000 lines (tests exempt); the gate's
file-size check enforces it. Don't grow a file on its exceptions list; split by
area instead.

## Comments

A comment explains the reason to a reader with no context. Never name task ids,
audit labels or earlier discussions.

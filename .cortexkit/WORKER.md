# Worker rules

These are standing rules for callosum workers. What's listed under "Pre-approved"
needs no question. Everything under "Ask first" does.

## Where things run

- **Every cargo command runs on the Linux build server:** `runon: "linux,16c"` for
  whole-suite runs, `linux,8c` for one crate. Set `workdir` to your checkout and
  never `cd` inside the remote command, since an absolute Mac path doesn't exist
  there.
- **Never run cargo on the Mac.** The only exception is macOS-only code
  (`cfg(target_os = "macos")`), and that needs asking first.
- **If the build server refuses a job before it starts, retry it.** A refusal
  means the job never ran.
- If a 16c job is refused before start for capacity, drop to 8c without asking.
- **The daemon end-to-end suites need the subconscious sibling.**
  `scripts/quick-check.sh <base>` submits them with it. If your sandbox can't
  run that, say so in your report and the head runs it.

## Gate before you deliver

1. **After your last edit:** run `cargo fmt --check` and
   `cargo clippy --locked --workspace --all-targets -- -D warnings`.
2. **Run each crate you touched once:** the whole `fed-core` and/or `fed-module`
   suite (`cargo test --locked -p <crate>`). Don't repeat full runs. If one fails
   for a reason you then fix, rerun only the affected tests and say so.
3. **For a bug fix, show the new test failing once without the fix.** Say how.
4. **Commit, and deliver with an item → test list.** Name anything you didn't run.

## Pre-approved, don't ask

- **Fixtures for a type you changed:** add the new field to struct literals and
  test fixtures outside your fence. List the files in your report.
- **Tests your change deliberately makes wrong:** update an existing test whose
  assertion your change invalidates, and explain the old and new contract in the
  commit message.
- **Wait for something that should happen:** a test wait for a positive outcome
  is a 30 s hang guard. Waits that check something does NOT happen stay short.
  Paused-clock durations are simulated time; leave them alone.
- **New files:** add every new file to the source lists the code scanners check
  (`runtime::SOURCE`, `store::SOURCE`, the test include lists). Add a test-only
  name to a structural guard's allowlist with a one-line reason.
- **Reports and inventories:** write them under `.cortexkit/internal-docs/`,
  uncommitted.
- **Test vectors generated from production code:** publish them as a NEW version.
  Never edit the files of a published tag. Update `SHA256SUMS` and the pin in
  `test-vectors/scan-vendored-ids.py`.
- **Sibling repositories:** read them, read-only.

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
- **Tracked files under `.cortexkit/`:** never commit one other than this file.

## Comments

A comment explains the reason to a reader with no context. Never name task ids,
audit labels or earlier discussions.

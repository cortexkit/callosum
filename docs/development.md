# Developing Callosum

## Local module settings

Give each daemon test rig its own config home and write its settings to
`<config home>/cortexkit/callosum.jsonc`. Seed paired devices, permission groups
and trust in that rig's Callosum store. Announce only when the test covers
mDNS: otherwise set `/network/announce_on_local_network` to `false`.

Private test services that deliberately use plaintext must opt in on the
Callosum process: set `CALLOSUM_ALLOW_INSECURE_ENROLLMENT=1` for HTTP enrollment
or `CALLOSUM_ALLOW_INSECURE_RELAY=1` for a relay without TLS. These are startup
flags, not settings, and each generates a startup warning. Do not set them on
deployed modules.

Daemon rigs built with `fault-hooks` can set `CALLOSUM_TEST_LIMITS` to one
JSON object of exact internal limits, for example
`{"max_body_bytes":4096,"default_deadline_ms":3200}`. It accepts
`max_in_flight`, `max_subscriptions`, `max_body_bytes`, `keepalive_interval_ms`,
`default_deadline_ms`, `reconnect_grace_ms`, `ledger_dispatch_max_ms`,
`ledger_retention_grace_ms`, `max_ledger_rows_per_peer`, and
`max_ledger_bytes_per_peer`. Unknown keys are refused. The environment value
is read at startup and overrides the corresponding settings-derived values in
test builds only. The production binary does not recognize the variable.

## The paired app for end-to-end tests

`crates/app-stdio` is a desktop app without a screen. It joins an account, pairs
with a computer and sends calls. A test in any language can drive it with JSON
lines and use it as "the app". It uses only what `cortexkit-fed-client` offers
every app. It isn't part of a release.

```sh
cargo build --locked -p fed-app-stdio
```

The program is `target/debug/fed-app-stdio`. One process is one device. It keeps
everything in memory and writes nothing to disk, so a new process is a new
device. It doesn't renew its device token, because the token lasts far longer
than a test run.

**The lines.** Write one JSON object per line to stdin and read one per line from
stdout. Stderr is only for logs. Requests run at the same time, so answers can
come in another order.

- A request is `{"id": …, "op": "…", …}`. The `id` is a string or a number that no
  running request uses.
- Each request gets exactly one last line: `{"id": …, "ok": {…}}` or
  `{"id": …, "error": {"code": "…", "message": "…"}}`. Any number of
  `{"id": …, "event": {…}}` lines can come before it.
- A line that can't be read gets an error too, and the program goes on. Its `id`
  is `null` if the line has no usable one, or if another request has it.

| `op` | Members | Events | `ok` |
| --- | --- | --- | --- |
| `join` | `control_url`, `account_id`, `account_token`, `device_name`, optional `signin_context` | `{"state":"pending","code":"…","enrollment_id":"…"}` if a person must approve the device. `code` is the 12 digits to compare, in three groups. `enrollment_id` names the request when approving it. | `{"fingerprint":"…","public_key":"…"}` once the device is active. `public_key` is the device's X25519 key, 64 lowercase hex digits. |
| `pair` | `code`, the text of the QR code (`ckpair:1/…`), optional `addresses` (a list of `host:port`), extra addresses to try | `{"words":["…","…","…","…"]}` to type on the computer, then `{"granted":true}` once the computer granted | `{"computer":"<fingerprint>"}` |
| `pair_confirm` | `pair` (the `id` of the pair request), `accepted` (true or false) | none | `{}` |
| `catalog` | none | none | `{"modules":[…]}`: what the computer offers this device. Each module has `module`, `operations` and `tools`. Each of those has a `name` and a `kind`, `read` or `change`. An operation also has `watch`, true if it's for `watch` and not for `call`. |
| `call` | `module`, `method`, `params`, optional `timeout_ms` (default 30000), optional `order` (see below) | none | `{"reply": …}`, the module's reply as JSON |
| `watch` | `module`, `method`, `params` | `{"notice": …}` for each notice | `{"ended":"<reason>"}` |
| `unwatch` | `watch`, the `id` of the watch | none | `{}` |

**Pairing.** The device must have joined an account first. After
`{"granted":true}`, `pair` waits for `pair_confirm` for as long as it takes: did the
command on the computer say that it accepted the words? Only `"accepted":true`
saves the computer. If stdin ends before that, nothing is saved. A computer that is
already paired gets no question, so `pair` ends without `{"granted":true}`. A code
never holds a loopback address, so a test on one machine passes `127.0.0.1:<port>`
in `addresses`.

**Which addresses it dials.** Like every app, it asks the library: the address that
answered while pairing and those in the account's device list, as far as they can
lead to the computer from this machine's own networks. It looks every 5 seconds
whether those networks changed. An address from `addresses` that pairing used is
always dialed, whatever network it is in. Then the program tries no addresses in
networks that this machine isn't in.

`pair` ends with one of these error codes if it doesn't succeed:

| Code | Meaning |
| --- | --- |
| `not_joined` | The device hasn't joined an account. |
| `not_ready` | The account's device list hasn't arrived yet, usually for about a second after `join`. The code wasn't used: send `pair` again with the same one. |
| `not_in_account` | The account's device list has no such computer. Nothing was dialed. |
| `no_answer` | The computer was reached but didn't answer. The likeliest reason: this device isn't in the device list that the computer has. A wrong or used code looks the same. |
| `computer_offline` | The computer isn't connected to the account right now, and none of its addresses could be reached. |
| `no_network_path` | The computer couldn't be reached, neither at its addresses nor over the account's relay. |
| `declined` | Somebody declined on the computer or typed other words, or the computer couldn't pair the device. The computer says which. |
| `expired` | The code is too old, a newer one replaced it, or nobody typed the words in time. |
| `not_confirmed` | `pair_confirm` said no. |
| `not_a_pairing_code` | The text isn't a pairing code. |
| `newer_version` | The code comes from a newer version. |
| `failed` | Another fault; the message names it. |

A code works only once. After any end that followed the words, the computer must
show a new one.

**Calls.**

- `call` takes no member that says whether it's a change. The computer's catalog
  says so. A name that isn't in the catalog counts as a change.
- `method` is an operation of the module, or else one of its tools. `params` is
  always an object.
- A change is sent once and never repeated. Its error also has `ran`: `yes`, `no`
  or `unknown`. An error from before the catalog arrived has `"ran":"no"` as well.
- `order` says which earlier changes of this program a change waits for: those with
  the same `order`, a string, in the order of the input lines. Without `order` it
  is the module's name, so changes to one module go out one after the other, and
  those to different modules don't wait
  for each other. `"order":{"now":true}` waits for none, not even if slow changes
  have taken all places they may take. At most 4 changes are out at once, fewer if
  the computer allows fewer. The wait counts against `timeout_ms`. `order` changes
  nothing for a read. If the catalog first calls a request a read and later
  calls it a change, the request takes its place in line at that point.
- A module's own error keeps its `code`, `message` and `detail`.
- `call` waits for the connection and the first catalog inside its time limit.
  `catalog` and `watch` wait up to 30 seconds.
- When the computer can't be reached, the error `computer_unreachable` also says
  how the connection to the account service is doing. That connection brings the
  device list with the computer's addresses. A call doesn't need it once the
  computer is connected.
- The same error has a `reason`, which says why there is no connection to the
  computer: `connecting` (no attempt has failed yet), `restarting` (the computer
  said so), `no_network`, `not_answering`, `closed_without_answer` (as a computer
  does to a device it doesn't know), `removed_by_computer` (the computer said
  that it doesn't accept this device any more), `not_paired` (this device has no
  pairing), `failed`, or `other` for one that this program doesn't know.
  Without `reason`, the connection was just lost or has just come back.
- The error `computer_removed` means that the account's device list no longer
  offers the computer. The program stops dialing it.

**After an approval,** the program notices within about ten seconds: the library asks
as often as the service says, which is every 5 seconds for the first ten minutes and
then once a minute.

**The end.** When stdin ends, the program ends its watches, closes its connections
and exits with 0. It doesn't wait for running calls to finish. They get an error
line first, and for a change that was sent `ran` is `unknown`.

**Secrets.** `account_token`, `signin_context`, keys and device tokens never appear
in an output line, a log or an error. For the same reason, an error of the account
service comes through as its code, without its text.

**A private account service without TLS** needs
`CALLOSUM_ALLOW_INSECURE_ENROLLMENT=1` in the program's environment.

An example with made-up values. Lines with `>` go in, lines with `<` come out. The
`pair_confirm` comes after the person has seen the command on the computer accept
the words.

```text
> {"id":1,"op":"join","control_url":"https://account.example","account_id":"example-account","account_token":"example-token","device_name":"Example desk"}
< {"id":1,"event":{"state":"pending","code":"1234-5678-9012","enrollment_id":"example-request"}}
< {"id":1,"ok":{"fingerprint":"example-device","public_key":"0f…20"}}
> {"id":2,"op":"pair","code":"ckpair:1/example"}
< {"id":2,"event":{"words":["apple","river","stone","cloud"]}}
< {"id":2,"event":{"granted":true}}
> {"id":3,"op":"pair_confirm","pair":2,"accepted":true}
< {"id":3,"ok":{}}
< {"id":2,"ok":{"computer":"example-computer"}}
> {"id":4,"op":"call","module":"example-notes","method":"notes.add","params":{"text":"Hello"}}
< {"id":4,"ok":{"reply":{"note":"example-note"}}}
```

## Doctor log-template manifest

After changing logging calls or doctor manifest metadata in a crate that
`ck-callosum` is made of, regenerate the embedded manifest through the
`cortexkit-log-manifest` library API:

```sh
CK_CALLOSUM_WRITE_DOCTOR_MANIFEST=1 cargo test --locked -p fed-runtime --lib \
  doctor::tests::doctor_manifest_is_fresh -- --exact
```

A path instead of `1` writes the manifest there, for a build server whose jobs can't
change the checkout. Without the environment variable, the same test regenerates in
memory and byte-compares the checked-in file. Review the resulting template and digest
changes before committing them.

## Vendored cross-repo vectors: drift check

Run `python3 test-vectors/scan-vendored-ids.py` (`--verbose` for per-file counts).
CI runs this check too. The scanner checks the snapshots in this repository, not
the current files in the producing repositories.

Producer-generated vectors check what another implementation actually emits,
rather than what Callosum expects it to emit. Each vendored corpus records its
source repository, commit, path and family in its `source` block. The consuming
tests' `every_vendored_case_has_a_consumer` checks catch a vendored case with no
consumer, but they cannot catch a producer adding cases that are not yet vendored.

### What the scanner checks

Module IDs can occur inside base64url-encoded JWS payloads. A plaintext search
cannot see them. The scanner checks plaintext as well as IDs found by two
independent methods: walking three-segment JWS tokens and decoding their payloads,
and sweeping for base64-looking segments without assuming a token shape. The
segment sweep must find every ID the token walk found. It can find more: an
unsigned token has an empty signature segment, so the three-segment walk misses it.

The scanner refuses an empty allowlist, unknown module IDs, or a scan that finds
no IDs or only synthetic ones. Synthetic control tokens check that both
discovery methods can find a known retired ID. The controls use realistic
segment lengths so they exercise the same discovery logic as the corpora.

### Compare against producer corpora

Before a release or after a producer reports a corpus change:

1. Run `find test-vectors -type f` and identify every file with a `source` block.
   Do not rely on a producer's list of the corpora it believes Callosum vendors.
2. Read each `source` block, verify the full 40-character commit hash, and
   compare the vendored family with the current family in the producer checkout.
3. Treat any difference as producer drift. Deterministic values such as `iat`
   and `jti` prevent incidental changes when the vectors are regenerated.
4. Re-vendor new cases and add a consumer for each. For a changed case, check
   whether the producer changed a contract or corrected a fixture before updating.

### Add a vector consumer

- Exercise the stages the production consumer runs, and assert which stage
  rejected a bad case rather than only asserting that something rejected it.
- Assert that a refused input was not partially applied. Truncating an over-limit
  set is not a refusal.
- Run an acceptance case before the refusal cases, so a consumer that refuses
  every input cannot pass.
- For signed families, verify at the corpus's `verification_times`, not the
  wall clock. Assert the signature verifies before testing a refusal that depends
  on later checks. Pure-data families do not need a clock.

## Landing and deploying

The gate scripts below submit their work as a job to a remote Linux build
service through `ck motor run`, and the local machine only submits and streams
logs. If you don't have access to that service, set `CALLOSUM_LOCAL=1` to run
`scripts/quick-check.sh` or `scripts/local-gates.sh` on your own machine. Their
daemon end-to-end lanes still submit through `scripts/e2e-remote.sh`; on Linux,
run `scripts/e2e-gates.sh` directly instead. To look again at suites that were red,
name them: `scripts/e2e-remote.sh introduce`. That run is no gate. The suite
`update_from_public` needs the sources of the last public version: `e2e-remote.sh`
checks them out from its tag, and with `e2e-gates.sh` you name a checkout in
`CALLOSUM_PREVIOUS_ROOT`.

Run `scripts/quick-check.sh [base]` (default `origin/master`) for changed-crate
tests, formatting, workspace Clippy and scans. Quick check snapshots the
working tree and resolves the base before submitting the job. Session,
call-path, store/schema and test-harness changes also select the daemon
end-to-end suites. The protected paths are in `scripts/lib/quick_check.py`.

Each macOS release ZIP (`ck-callosum-darwin-arm64.zip` for Apple silicon or
`ck-callosum-darwin-x64.zip` for Intel) holds
`Connected Devices.app` with `ck-callosum` and `THIRD-PARTY-NOTICES.md` inside it
and nothing beside it, while the other four release ZIPs hold the executable and
`THIRD-PARTY-NOTICES.md` at their root. `scripts/deploy-local.sh --package`
installs the plain program, signed again with your own identity. Choose the
ZIP for the machine's architecture.
It takes the program out of the app, because only `ck upgrade` installs apps:

```sh
scripts/deploy-local.sh --package <folder>/<package>.zip
```

The `.sha256` file has to lie beside the package, and the commit that the
program names has to be on `origin`. Nothing is compiled on your computer, which
matters: a release build occupies all cores for several minutes. The state of
your checkout doesn't matter either.

To deploy a commit that has no package yet, commit on local `master`, then run
`scripts/deploy-local.sh` without arguments from a clean tree on that branch.
Unpushed commits are allowed, so you can observe a change before the full gates;
the script warns when the deployed commit is not pushed yet, and builds the
release binary locally.

Either way, the script places a copy, not a symlink into `target/`, in
`~/.local/share/cortexkit/bin`. It signs the copy with an Apple Development
identity, hardened runtime and no entitlements. Hardened runtime stops another
process of the same user from attaching a debugger and reading the launch nonce
out of callosum's memory. The team identity keeps macOS privacy grants, such as
Local Network access for router discovery and mDNS, across rebuilds. Set
`CK_CALLOSUM_SIGN_IDENTITY` to choose the identity; otherwise the script uses
the keychain's Apple Development identity and refuses if there is none or more
than one. The script checks the signing flags on the placed file, restarts the
module, and then checks the running process: it is healthy, reports the expected commit as
its build, runs the placed file, and refuses a debugger attach. There is no
Linux or Windows deploy script. Watch `ck module status callosum` and
`ck --json provenance callosum`, and exercise the phone call path. The script
can roll back only when the backup binary supports the current store schema.

After verifying the deployment, run `scripts/remote-gate.sh HEAD` for the
exact-commit Linux gate and `scripts/e2e-remote.sh` for the daemon end-to-end
suites, then push. To check the working tree, `scripts/local-gates.sh [--e2e]`
also submits to the Linux build service. The `--e2e` and quick-check end-to-end
lanes run `scripts/e2e-gates.sh` directly in that job. Do not set
`CALLOSUM_IN_JOB=1` on the submitting machine; the wrappers set it inside the
remote job to prevent nested submissions.

The submission wrappers use `scripts/lib/motor_submit.sh`. By default it finds
`subconscious` next to the repository, including when run in a linked worktree;
set `SUBCONSCIOUS_ROOT` to override discovery. It snapshots the sibling using
`ck motor run --sibling` and sets `SUBCONSCIOUS_ROOT` and
`CALLOSUM_SUBC_TARGET_DIR=$PWD/target/subc` in the job so the daemon builds
outside the read-only sibling snapshot.

The wrappers stream suite logs and return the suites' exit code. They retry
refused submissions (`ck motor run` exit 200) and reattach to the same job after
connection loss (exit 201); they never restart a job that ran and failed or fall
back to a local build. `scripts/remote-gate.sh` uses a clean checkout outside the
repository; set `CALLOSUM_GATE_DIR` to choose its location. The build service
rejects nested workspaces. `scripts/e2e-gates.sh` is the standalone Linux entry
point for the daemon suites. Full gates print timings and log paths and fail if
any stage fails.

Linux does not compile `#[cfg(target_os = "macos")]` code. For changes to those
paths, opt into a native check with `CALLOSUM_LOCAL=1 scripts/quick-check.sh [base]`
or `CALLOSUM_LOCAL=1 scripts/local-gates.sh`. Selected daemon end-to-end suites
still run through `scripts/e2e-remote.sh`.

## Native CI on every release target

`ci.yml` tests natively on each of the six release targets, for the same
triggers as `Test (ubuntu)`, including pushes to `train/**` and `master`:
`Test (windows-x64, …)` on `windows-latest`, `Test (windows-arm64, …)` on
`windows-11-arm`, `Test (linux-arm64)` on `ubuntu-24.04-arm`,
`Test (darwin-arm64)` on `macos-latest`, and `Test (darwin-x64)` on
`macos-15-intel`. `Test (macos-15)` also runs the Apple silicon suite on the
oldest macOS that CortexKit supports. Each job first checks that the runner's
architecture and Rust host match its target, so nothing is cross-compiled.
`Test (ubuntu)` also runs the two-daemon loopback suite (`two_daemon_e2e::`).
`Checks (ubuntu)` runs formatting, the path-dependency and internal-file checks,
Clippy in the dev and release profiles and the vendored vector scan. The macOS and Linux ARM64
jobs run `cargo test --locked --workspace --all-targets`. Each Windows
architecture has two jobs with native Windows Rust, not WSL. `libraries` runs the
unit tests of the libraries (`cargo test --locked --workspace --lib`, with a cfg
that keeps Cargo from building `fed-module`'s library twice, see the end of
`crates/fed-module/Cargo.toml`), and
`programs` runs `cargo clippy --locked --workspace --all-targets -- -D warnings`,
every other test target and the documentation tests. Every test
job has a 180-minute timeout. No job caches build artifacts: dependencies are at
most two and a half minutes of a build, and the lockfile changes too often for a
cache to be found. The Release workflow builds assets only for a commit whose
push CI passed all of them (see `docs/release.md`).

A unit test of the libraries `fed-store`, `fed-runtime` and `fed-module` that opens
a new store gets a copy of one that has run every migration, and none of its stores
waits for the disk after a commit
(`crates/fed-store/src/store/migrated_copy_tests.rs`). Running the 113 migrations
with a flush each took most of the time of the Windows jobs. Integration tests and
the programs open their stores as in production.

`scripts/train-push.sh` delegates the landing verdict to `scripts/watch-ci.sh`,
which checks the whole workflow, so failures on Windows block landing too. Run
both scripts with `WATCH_CI_WORKFLOW=ci.yml` in this repository; their default is
`tests.yml`. The train precondition checker
(`scripts/check-train-preconditions.sh`) enforces the shared trigger, condition,
concurrency and timeout rules. It accepts a
`github.event_name` condition only on those jobs of the Release workflow that belong
to a run by hand or to a tag.

The normal test command does not run the `#[ignore]` daemon end-to-end suites.
They need a `ck-subc` build from a sibling `subconscious` checkout and POSIX
process-group teardown. Run them on Linux with `scripts/local-gates.sh --e2e`
or `scripts/e2e-gates.sh`. CI runs only the two-daemon loopback suite, on
`Test (ubuntu)`. Windows CI tests the non-ignored suite, not Windows daemon
installation, router discovery or WAN probes.

Windows directory synchronization is a no-op: file bytes are synced before
publication and NTFS rename is atomic, but a newly created directory entry may
be lost after an immediate power cut. Unix directory sync is unaffected. The
retirement journal retains the Windows read access needed for locking, and
pairing confirmation reads through the locked handle because Windows byte-range
locks deny reads from a second handle.

`.gitattributes` preserves committed fixture bytes and Rust source LF line
endings, so structural checks can match exact source lines. The Ubuntu and
Windows test jobs print `git ls-files --eol` for the pinned files and compare
checked-out fixture bytes against the index.

# Federation runbook

How to set up, verify, and tear down federation between two subc daemons.

## 1. Binaries

Both machines need `subc-core`, and the serving machine also needs whatever
modules it will expose. Build from the pinned commits:

```sh
# in subconscious/
cargo build --release --bin subc-core            # both machines
# in callosum/
cargo build --release -p fed-module --bin ck-callosum   # both machines
```

One binary, two roles by argv: subc supervises it with `--subc` (serve mode);
any other invocation is the operator CLI. It lives in the fleet bin dir
(`~/.local/share/cortexkit/bin/ck-callosum`), which is where both the `ck`
umbrella dispatch discovers it and subc.jsonc's program path points.

On macOS, deploy with `scripts/deploy-local.sh`, never by hand. It places a
copy (not a symlink to `target/`), signed with hardened runtime and no
entitlements, then restarts the module and checks the running process. Hardened
runtime is what stops another same-user process from attaching a debugger and
reading the launch nonce out of callosum's memory. A plain `codesign --force
--sign -` without `--options runtime` strips it silently, so the script checks
the flags on the placed file and refuses to finish unless a debugger attach to
the running daemon is refused. It deploys only a clean tree at `origin/master`.
This is the macOS deploy path; on Linux and Windows there is no deploy script
yet.

The operator CLI is reached as `ck callosum <cmd>` (the umbrella `ck` transparently
execs `ck-callosum <cmd>`) or as `ck-callosum <cmd>` directly. If `ck` is not installed,
use `ck-callosum <cmd>` directly.

`ck callosum --help` (also `-h` or `help`) lists the commands.
`ck callosum --version` (also `-V`) prints one line,
`ck-callosum <crate version> (<first 12 hex of the build commit>)`, and exits 0;
it opens no store, reads no config and touches no network or daemon, so it is
the way to confirm which build a copied binary is.

The subc wire crates and the commons crates (`cortexkit-store`,
`cortexkit-store-types`, `cortexkit-log`) come from crates.io.

## 2. Device identities

One protected identity per machine, created by the running daemon directly in
claustrum, never copied between machines. First setup no longer uses `keygen` or
`key upgrade`; both commands are removed.

1. Configure claustrum with module-secret support (the API used by
   `cortexkit-claustrum-client` 0.13.0) and managed callosum storage as in §4.
2. Create the profile with no peers yet, for example:

   ```json
   {"device_key_path":"/etc/fed/device.key","listen_addr":"0.0.0.0:7841","peers":[],"expose_profiles":{}}
   ```

   `device_key_path` is the **legacy identity import source**, not a location
   where a new key will be written. Keep the configured path for upgrades.
   A dial-only computer can omit `listen_addr`.
3. Start supervised callosum. After registration, it connects to its own vault
   through its own daemon connection, so the vault knows the caller is callosum
   (a connection that can't prove that sees no module secrets). An unreachable
   vault keeps startup waiting;
   only health is served until the identity has loaded. A fresh store with no
   legacy file and no vault identity provisions a protected identity. A store
   that already records a public identity instead refuses to mint a replacement:
   restore the original identity before restarting, or existing pairings break.
4. Print the recorded public key and fingerprint, then exchange public keys and
   add peers as in §3:

```sh
ck callosum fingerprint
# For a non-default managed store:
ck callosum fingerprint --store /path/to/callosum/store.db
```

The old `fingerprint <key-or-profile-path>` form is refused without opening the
path. The public identity must first have been recorded by the daemon.

At startup each legacy secret is imported separately: list the attested module
space, create an absent item, read it back, compare its bytes, then delete the
file and its matching atomic-write staging copies. An equal existing item needs
no put. A differing item stops startup and preserves that item's remaining files;
never delete the vault identity to resolve a mismatch without restoring the
original identity. A crash or lost put reply is recovered by reading and comparing,
not blindly writing again. The protected identity item cannot be replaced by an
ordinary callosum update; only the operator can delete it.

| Legacy import source | Module-secret item |
|---|---|
| `device_key_path` | `identity` (protected; versioned X25519 private key + Ed25519 seed) |
| `rendezvous.device_token_path` | `device-token` |
| Device key path with extension `push-seal.key` | `push-seal.current` |
| Device key path with extension `push-seal.<public-hex>.key` | `push-seal.<first-52-public-hex>` |
| Token path with extension `pending-enrollment.json` | `pending-enrollment` |
| Token path with extension `enroll-transition.json` | `enroll-transition` |

All items are private to callosum's attested module space. No cloud or phone wire
format changes. Plain pins and revocation history remain in the managed store.
If claustrum answers `unknown_method`, it predates module secrets: callosum
imports nothing, retains every legacy file, temporarily uses the file backend,
and emits one upgrade warning. Upgrade claustrum, then restart callosum to import.
`identity_error` in [health.check](push-wire.md#identity-health-in-healthcheck)
distinguishes that compatibility mode from an unreachable vault.

## 3. Profiles + manual verification

`ck callosum` mutates plain JSON profiles on disk, then validates the result by
parsing it back through the real profile loader before replacing the file.

Enrollment start, resume and withdrawal require HTTPS. For an isolated
development rendezvous service only, set `rendezvous.allow_insecure_enrollment`
to `true` to permit plain HTTP. It defaults to `false` and logs a startup
warning when enabled. `rendezvous.allow_insecure_relay` does not affect enrollment.

**First setup is an empty profile, then daemon startup, then `fingerprint` and
`add-peer`.** The daemon provisions its identity in the vault and records the
X25519 and public Ed25519 identity halves in its store. Existing identities are
imported without changing their X25519 private key; a legacy identity without an
Ed25519 companion gets one during import, in memory before protected creation.
If the store already records an Ed25519 public companion, a differing or missing
private companion refuses startup instead of generating a replacement.
Creating a new profile with `add-peer --device-key` still only writes configuration:
the argument names the legacy import source without opening a private file.
Daemon startup validates the self-peer check against its actual identity.
After startup, `fingerprint`, existing-profile edits (`add-peer`, `expose`,
`peer set-profile`), `verify-code`, pairing and roster lookups use public store
state, never the private identity item.
For a non-default store, pass `--store` where supported or set `FED_STORE_PATH`
to the daemon's managed `store.db`; the CLI does not create or migrate it.

Share-v1 currently refuses peers with `OrgGrant` roster provenance or a required org transport gate (`bye fed_share_unavailable` at the share hello, `fed_not_exposed` at call authorization); org transport admission for share sessions is not wired up yet.

### Pair an account device (recommended)

On the phone, open **Add a computer** and select the computer running the pairing
command. On that computer, run in a terminal:

```sh
ck callosum pair
```

The computer lists this account's unpaired registry devices by number, device
name, platform and short fingerprint. Revoked/tombstoned devices, existing peers
and this computer are hidden. Choose the phone's number, explicitly choose its
type (`phone`, `sim`, `app` or `computer`), and choose one of the profile's permission groups
(`expose_profiles`). The platform is only a display hint, never a type choice.
Compare the six groups of five digits on both screens and type the code shown
on the phone into the computer. Whitespace, hyphens and letter case are ignored;
different characters are never substituted. A registry row only suggests a key:
no peer is added or trusted by the interactive flow before the code matches.
On a mismatch it prints `That code doesn't match. Nothing was paired.` without
leaving a peer, roster grant or pairing window behind.

For scripts, compare the pairing codes in two steps (no terminal needed):

```sh
ck callosum pair --device <fingerprint> --class phone --expose-profile <name>
# Compare the printed code with the other device, then type its code:
ck callosum pair --device <fingerprint> --confirm-code <code>
```

Use the full fingerprint, available from `ck callosum fingerprint` on the other
device. The first step adds an **unverified** peer and opens a ten-minute window;
only a matching typed code confirms it. A mismatch closes the window and removes
the entry this command added. The registry name becomes the peer name, with
`-2`, `-3`, etc. appended when needed. Profile replacement preserves its file mode.

Both forms use `FED_PROFILE`, else `~/.config/cortexkit/fed-profile.json`.
The store uses `--store` or `FED_STORE_PATH`, else the daemon's data-home path
`cortexkit/callosum/store.db`. Start the daemon once to migrate the store and sync
the account registry (including device names). The CLI never migrates a store.
Registry rows carry no machine ids, so these forms use the existing v1 fallback,
including for phones. Selecting `computer` declares its type but does **not** bind its
machine id; use the explicit v2 ceremony below when that binding is needed.

### Pair a phone or app with another computer

Use remote pairing when the computer that will receive the new device (the
**target**) is not the computer where you can compare codes (the **confirming
computer**). The two computers must already be paired and running their daemons.
On the target, configure the initial permission group for each class you intend
to allow: `remote_pairing.profiles.phone` and `remote_pairing.profiles.app` in
`fed-profile.json` name entries in `expose_profiles`.

1. On the **target**, allow the confirming computer to confirm new devices:
   `ck callosum remote-pair allow <computer> --classes phone,app`. Use just
   `phone` or `app` to allow one class. The list replaces the previous setting;
   `ck callosum remote-pair allow <computer> --off` turns off both classes
   without unpairing any devices.
2. On the **confirming computer**, run `ck callosum remote-pair devices` to
   list eligible devices by name, platform, class and short fingerprint. Then
   run `ck callosum remote-pair add <target-computer> <device>`; omit `--class`
   to use the listed class, or specify `--class phone` or `--class app`.
   Wait for the CLI to print `Ready`. Then, on the **phone or app**, start
   pairing with the target computer. Starting on the phone or app first fails
   because the target hasn't opened its pairing window. If that happens,
   try again on the phone or app after `add` says `Ready`.
   Compare the six-digit code with the one displayed on the phone or app,
   type `yes` only if they match, and follow any daemon confirmation prompt.
   Wait for the CLI to report whether the pairing was granted. Ctrl-C asks
   the daemon to cancel the attempt.
3. For a **phone**, vault access remains on hold until you approve it on the
   **target**. When ready, run `ck callosum vault-hold clear <phone>` there
   and follow any daemon confirmation prompt. This step does not apply to apps.

Names must identify one device; if a name is ambiguous, use the full 32-hex
fingerprint printed in the error. A short fingerprint is only a display hint.
These commands talk to the local daemon and do not edit the store.

### Pair a manually configured peer (existing `--peer` form)

1. Create the serving profile before starting the daemon. The first `add-peer`
   on a missing profile needs `--device-key` and no store. Without `--address`,
   this profile listens on `0.0.0.0:7841`.

```sh
ck callosum add-peer /etc/fed/serving-profile.json \
  --device-key /etc/fed/device.key \
  --name laptop \
  --pubkey <laptop public_key_hex>
```

2. Create the origin profile on the dialing computer. Supplying `--address`
   makes this profile dial the serving side.

```sh
ck callosum add-peer ~/.config/fed/origin-profile.json \
  --device-key ~/.config/fed/device.key \
  --name box \
  --pubkey <box public_key_hex> \
  --address <box public IPv4>:7841
```

Start the supervised daemon on each computer with its new profile before the
verification/confirmation steps below. Existing-profile edits keep the strict
self-peer check and require the daemon-recorded public identity.

3. Compare the verification code out of band on BOTH machines. The two commands
   must print the same 6×5-digit code.

```sh
ck callosum verify-code /etc/fed/serving-profile.json --peer laptop
ck callosum verify-code ~/.config/fed/origin-profile.json --peer box
```

If either profile pins the wrong public key, the codes differ. Do not confirm
or expose anything until the operators resolve the mismatch.

4. After the humans compare matching codes, open a pairing ceremony on each
   machine before confirming. Every confirmation is bound to the enrollment ID
   and roster version captured by that ceremony; a raced re-enrollment makes the
   confirmation stale instead of restoring trust to the replacement enrollment.
   Typed `pair <profile>` requires `--store` or `FED_STORE_PATH` for its ceremony.
   Set `FED_STORE_PATH` to the managed store on each computer before the examples
   below; public-only lookups can otherwise use the daemon's usual data-home path.

   **The daemon must have run once on each machine first.** Only the daemon
   creates and migrates the store. `pair`, `verify-code --confirm` and
   `roster retire` refuse a store path that does not exist, and a file the
   daemon never migrated (no `fed` record in its `cortexkit_schema_version`
   table), with "start the daemon once so it creates and migrates the store,
   then re-run the command". They never create the file or any table: a store
   the CLI created first could not be opened by the daemon afterwards (its
   migrations fail with "table ... already exists"), and the only recovery
   was deleting the store and the pairing in it.

   These v1 examples declare simulated peers, irrespective of their profile
   names. Use `--class phone` only for an actual phone. Real computers must use the
   v2 ceremony below; pairing never infers a class from a name, key or platform.

```sh
ck callosum pair /etc/fed/serving-profile.json --peer laptop --class sim --window 600 --store "$FED_STORE_PATH"
ck callosum pair ~/.config/fed/origin-profile.json --peer box --class sim --window 600 --store "$FED_STORE_PATH"
ck callosum verify-code /etc/fed/serving-profile.json --peer laptop --class sim --confirm
ck callosum verify-code ~/.config/fed/origin-profile.json --peer box --class sim --confirm
```

Alternatively, rerun each `ck callosum pair` command with the displayed code in
`--confirm-code`; it consumes the same pinned ceremony.

**Binding the peer's machine id (box-to-box pairings).** Each machine's id is in
its daemon's `<data home>/cortexkit/machine-id` file (`$XDG_DATA_HOME`, else
`~/.local/share`). To bind the peer's id to its roster row, give it when the
window OPENS, on both machines:

```sh
ck callosum pair /etc/fed/serving-profile.json --peer laptop --window 600 \
  --peer-machine-id <laptop's machine id> --class computer --store "$FED_STORE_PATH"
ck callosum pair ~/.config/fed/origin-profile.json --peer box --window 600 \
  --peer-machine-id <box's machine id> --class computer --store "$FED_STORE_PATH"
```

When both machines have an id, the printed code is v2: it covers both keys AND
both ids, so matching codes mean the humans compared both. Confirm with
`--confirm-code` (or `verify-code --confirm`); confirmation uses the id pinned
at open, so it does not need to be repeated, and a different id there is
refused. Notes:

- v2 forces `device_class=computer`: `--class` may be omitted, but any explicit
  class other than `computer` is refused. v1 requires `--class phone`, `--class sim`
  or `--class app` on both window-open and confirmation commands; missing class and `--class computer`
  are refused by name. The class was called `mac` before schema 49; `--class mac`
  is refused everywhere with a message naming `computer`, and the store migration
  rewrites rows stored as `mac` to `computer`. `verify-code --confirm` follows the same rules.
- Without `--peer-machine-id` (a phone never has one) the code is v1, exactly
  as before, and nothing is bound. A re-pair without it CLEARS a previous
  binding and rewrites the class from the new declaration.
- Giving `--peer-machine-id` on a machine with no machine-id file is refused;
  start its daemon once so it writes its id.
- The ceremony refuses an id another roster row already holds, naming both
  fingerprints. A re-keyed machine whose old row was never retired: retire the
  old row (see below). Two live machines with one id: one is a clone and needs
  a new machine id.
- On a store the daemon has not migrated since this release, the ceremony
  refuses and says so: start the daemon once, then pair. A window left open
  across the daemon upgrade that adds schema v34 confirms as missing (v34
  recreates the ceremony table); open a new window.
- Plain `verify-code` without `--confirm` always prints the v1 code; use the
  code `pair` printed when ids are bound.

5. Add exposure only after both peers are verified. Before confirmation,
   `ck callosum expose add` exits 2 and refuses the mutation.

```sh
ck callosum expose add /etc/fed/serving-profile.json \
  --peer laptop \
  --module stub \
  --tool stub_echo
```

Management exposure uses the same command with `--operation usage.get` instead
of `--tool ...`.

Consumed services remain unexposable except for nine `claustrum` management
operations: `secret.home`, `secret.phone_keys_register`, `secret.deposit_keys`,
`secret.deposit`, `secret.approve`, `secret.list`, `secret.delete`,
`secret.revoke_grant`, and `manifest.approve`. Phones deposit sealed secrets
and post signed approvals straight to the vault, ask any vault which computer
holds the secrets, and approve a bot's GitHub App gaining a repository. Each
operation must be exposed explicitly, and each call checks the current roster
class: only `phone` may invoke these operations, never `computer`, `sim`, `app`,
or an unknown class. Reclassifying a phone removes this access on its next call after
the roster cache updates. Calls retain `fed-phone:<fingerprint>`, not
`callosum-self` (the identity for callosum's own vault calls). Other vault
operations and all vault tools remain unexposable;
`share_operations` must not contain vault operations. This exception requires a
vault version that accepts the phone operations before it is usable.

Callosum's routes carry no project, including peer call, watch and share routes
and its own vault and key-read routes. It declares `bind-no-project/v1` in its
registration manifest. Legacy peer
`bind_identity.project_root` values are ignored. CLI-created peers write only
session `fed-peer-<name>`, with no project root. Profiles must not contain `harness`:
callosum stamps `fed-phone:<fingerprint>`, `fed-sim:<fingerprint>`,
`fed-app:<fingerprint>`, `fed-computer:<fingerprint>` or
`fed-unknown:<fingerprint>` from the live roster and verified peer key.
Only `fed-phone:` denotes an operator-declared phone; a simulator's device key
is accessible to same-user processes under CoreSimulator and carries no operator
authority. A NULL class on a legacy row is stamped `fed-unknown:`.

### Seed a calling-only app profile

Add this entry under `expose_profiles` in `fed-profile.json` if you don't
already maintain an `app` profile. Pair with `--class app --expose-profile app`;
the class comes from pairing, not the profile's name. The app dials the paired
computer and serves no providers. Everything not explicitly listed is denied,
including all vault operations. Do not copy a phone's expose profile.

```json
{
  "app": {
    "expose": [
      {"module":"occipital","operation":"session.transcript_page"},
      {"module":"occipital","operation":"session.display_read"},
      {"module":"occipital","operation":"session.details"},
      {"module":"occipital","operation":"session.media"},
      {"module":"occipital","operation":"session.request_context"},
      {"module":"occipital","operation":"display.views"},
      {"module":"occipital","operation":"display.template"},
      {"module":"occipital","operation":"session.tool_records"},
      {"module":"occipital","operation":"session.tool_detail"},
      {"module":"occipital","operation":"display.model_names"},
      {"module":"occipital","operation":"session.notices"},
      {"module":"occipital","operation":"session.wake_records"},
      {"module":"occipital","operation":"commands.list"},
      {"module":"occipital","operation":"commands.preview"},
      {"module":"occipital","operation":"session.transcript_watch"},
      {"module":"occipital","operation":"session.display_watch"},
      {"module":"occipital","operation":"session.tool_records_watch"},
      {"module":"occipital","operation":"session.notices_watch"},
      {"module":"occipital","operation":"session.enqueue_user_message"},
      {"module":"occipital","operation":"session.stop"},
      {"module":"occipital","operation":"session.stop_all"},
      {"module":"occipital","operation":"session.promote_send"},
      {"module":"occipital","operation":"commands.run"},
      {"module":"occipital","operation":"upload.begin"},
      {"module":"occipital","operation":"upload.chunk"},
      {"module":"occipital","operation":"upload.status"},
      {"module":"occipital","operation":"upload.finish"},
      {"module":"occipital","operation":"upload.abort"},
      {"module":"occipital","operation":"upload.place"}
    ]
  }
}
```

Watches count against Occipital's 24-per-route cap. Changes (including sends,
Stop and commands) retain change-request semantics and use the exactly-once
ledger. This is a partial seed: Prefrontal, Magic Context, Astrocyte, AFT,
Entorhinal and Colliculus operations stay denied until their owners' checked
operation lists are added.

### Enable a sharing switch

Computer pairing and re-pairing turn on `claustrum/vault` automatically, with no
separate operator confirmation prompt. Store schema 67 enables it once for already-paired verified
computers, including computers restored from a trust backup from before schema 67. A later
`off` survives restarts, trust restore and vault updates until the next re-pair.
Phone, sim, app and unknown-class pairing, and later class edits, do not turn it on.
While on, the vault switch follows every currently declared vault operation,
including new watch operations; `needs_review` stays false. Other modules' switches
still hold added operations for review. The vault's separate
`ck auth federation sharing off` opt-out remains enforced by the vault itself.

To enable a named sharing switch for a paired computer, replace the example
fingerprint below with its full 32-hex fingerprint from `ck callosum devices`:

```sh
ck callosum share 0123456789abcdef0123456789abcdef claustrum/vault on
```

Use `off` to disable the switch. A unique paired device name, such as
`ck callosum share "Test VM" claustrum/vault on`, is accepted as a convenience.
Names can repeat or change: an ambiguous name is refused without changing
sharing, and the error lists every match with its fingerprint. An exact
fingerprint always takes precedence over a name match; prefixes are not
accepted. The operator confirmation for enabling a switch shows both the
display-safe peer name and its full fingerprint. Pairing enables only the vault
switch, and disabling needs no operator prompt.

### Backfill a legacy peer's device class

Only NULL classes may be backfilled. Changing an existing declaration requires
re-pairing. The daemon must first migrate the store (schema v39); neither this
command nor `pair` migrates it. The store defaults to `--store`, else
`FED_STORE_PATH`, else the daemon store; a peer name resolves via
`FED_PROFILE`, else `~/.config/cortexkit/fed-profile.json`, and the resolved
name is shown alongside the fingerprint and bound machine id (setting
`FED_PROFILE` is optional when the default profile holds the peer):

```sh
ck callosum roster set-class <peer-name-or-fingerprint> phone --store <store.db>
```

Inspect the printed name, fingerprint and machine id, then answer `yes` on stdin.
EOF, a blank answer, or any other answer refuses without writing. `--yes` is not
allowed. A fingerprint also resolves a roster row not in the profile; its name
is reported as unavailable. Backfill and re-pair are published into admission's
live roster cache by the existing 15-second poller; no daemon restart is needed.
Use `app` in place of `phone` for a calling-only app. Trust export/import
preserve the recorded class; an older document imports NULL.
Only verified `computer` peers' catalogs register `fed:<fingerprint>:*`
providers. If a legacy computer still has a NULL class, backfill it to
`computer` before relying on its re-exports.

The current fed-module reads the profile at startup only. Every `add-peer`,
`verify-code --confirm`, or `expose add/remove` updates JSON on disk
immediately, but you must restart the supervised fed-module before the new
routing state takes effect.

### Appendix — profiles are still plain JSON

Profiles remain plain JSON files. `ck callosum` is a convenience + validation layer,
not a second config format. If you need to inspect or hand-edit `listen_addr`,
`bind_identity`, or an exposure list directly, do it in JSON and keep the file
valid under `fed_core::profile::Profile::parse`.

### LAN mDNS discovery

A listening profile advertises `_cortexkit._tcp` on the local LAN by default.
Set the profile-level `mdns_advertise` flag to `false` to suppress it on a shared
network:

```json
{ "mdns_advertise": false }
```

Cloud rendezvous and the other discovery paths are account-scoped: they reveal
addresses only to devices enrolled in the same account through a service that
authenticates the reader. mDNS is different: it is LAN-scoped and unauthenticated,
so every device on the segment can learn that this machine participates in a
federation. The record contains the listener details and a truncated transport-key
fingerprint, never the raw key, but turn the flag off when that participation
disclosure is inappropriate for the LAN.

### Enrolling a computer in the account

A computer joins the account's rendezvous registry with `ck callosum enroll`,
which needs a fresh human sign-in by the account holder. The rendezvous refuses
machine-key tokens here on purpose: adding a device to the account's dialable
roster must not be possible with a stolen machine key. Pass the sign-in token in
an owner-only file (`--account-file`), never on the command line, where other
local users could read it with `ps`. The running callosum daemon owns the identity
key and device token; start it with the intended profile before enrolling. The
CLI sends the sign-in token to that local daemon, which never stores it.

Before enrollment, configure the profile's `rendezvous` block with the deployment's
`control_url`, `relay_base_url` and `device_token_path`, then restart callosum to
load it. `device_token_path` is the **legacy token/journal import source** only;
first enrollment creates the vault's `device-token` item, not a new file.
`enroll`, `login`, `devices remove`, `devices removal-cancel` and `withdraw` all
require the running daemon. They accept neither `--key` nor `--credential`, and
no positional path to the daemon's device-token file. `--account-file` and
`login --token-file` are temporary request inputs, not daemon configuration.

At startup, the account server's pinned public signing key and readable device
revocations are copied into the store before the device token is validated.
Missing files and old plain-token files still allow startup
so `login` can repair them. Malformed structured JSON stops startup instead of
silently losing revocations; the error names the file and tells the operator to
move it aside, restart callosum, then run `ck callosum login`. Keep the moved file
owner-only and recover any needed revocation history from a trusted backup before
discarding it.
A legacy plain-token file or JSON with a missing/non-string `device_token` cannot
be compared to the vault's token bytes. Such files are retained, not imported.
One warning names the file and `ck callosum login` repair. A later
successful login writes and reads back the vault token before deleting the
superseded invalid legacy file, with an informational cleanup log.

For a repairable local token/pin error, `health.check` includes
`rendezvous_credential_error: "local_device_credential_invalid"` alongside the
existing rendezvous status. The field is `null` after the next successful local
credential check; it never exposes a token or file path. See
[rendezvous credential health](push-wire.md#rendezvous-credential-health-in-healthcheck)
for the desktop/terminal reader contract.

On an account with new-device approval enforced, enrollment also needs the
sign-in context the account service returns with that login (`--signin-context-file`).
The context is bound to that exact token and lasts five minutes from the
sign-in, so enroll within five minutes. Without it, or once it expires, the
challenge is refused with 403 `signin_context_required`; sign in again. The new
computer then waits for approval from one of your existing devices.

```sh
# 1. Save a fresh sign-in to temporary, owner-only files.
# Add --no-browser on a headless machine; approve on any device.
enroll_dir=$(mktemp -d)
chmod 700 "$enroll_dir"
trap 'rm -rf "$enroll_dir"' EXIT HUP INT TERM
ck account human-token --output "$enroll_dir/account.jwt" \
  --signin-context-output "$enroll_dir/signin.context"
chmod 600 "$enroll_dir/account.jwt" "$enroll_dir/signin.context"

# 2. Enroll within five minutes.
ck callosum enroll \
  --control-url https://rdv.cortexkit.io \
  --account-file "$enroll_dir/account.jwt" \
  --signin-context-file "$enroll_dir/signin.context" \
  --device-name "<name the phone shows>" --platform <linux|macos|windows>

# 3. Delete the human sign-in token and context immediately afterwards.
rm -rf "$enroll_dir"
trap - EXIT HUP INT TERM
```

The daemon keeps the device token in its own vault module space, replacing it
with `expected_version` on login and renewal. The CLI accepts no daemon
credential or identity-key path. After the next control connection, the log shows
`rendezvous lists this device's capabilities: ["fed-serve"]`, which is what
makes the computer appear in the phone's "Add a computer" list.

Pending enrollment displays its verification code immediately and polls through
the daemon. If interrupted, delete the temporary human sign-in files as above;
`ck callosum enroll --resume` resumes the saved pending enrollment without them.
`ck callosum withdraw` withdraws that pending enrollment through the daemon.

`ck callosum login` is the repair/import command for an already-issued device
token, not human sign-in. It sends `--token-file <temporary-owner-only-file>`
and `--account-key-id` / `--account-key-pubkey` to the local daemon. Delete that
temporary input after a successful import. If import fails, keep it owner-only
for retry until the daemon confirms storage; it may be the only durable copy of
the issued device token.
Neither `login` nor `enroll` accepts `--key`. `keygen` and `key upgrade` are removed;
identity provisioning and legacy companion upgrade happen only at daemon startup.

### Choosing a message hub

`ck setup` and `ck upgrade` make a lone computer its own message hub without
an extra prompt. They do not promote a computer with an existing hub choice
or computer pairing record, including a pairing still awaiting verification
or marked as removed. Paired phones, simulators and desktop apps do not
receive hub choices or prevent solo setup.

To choose a hub yourself, run `ck callosum hub set self`. If this computer is
already the hub, this does nothing and does not prompt. Otherwise, an
existing choice (including a cleared choice) or any
computer pairing record requires confirmation. Setting a hub by name or
fingerprint and clearing the hub also require confirmation. If a computer pairs
or a different choice is recorded while the first hub is being set, rerun the
command to confirm; the unconfirmed request changes nothing. Use
`ck callosum hub show` to see the current choice and any conflict.

If two computers already run different hubs when they pair, neither switches
automatically. Pairing and sharing still work. Choose which hub to keep, then
run and confirm `ck callosum hub set <name or fingerprint>` on the computer
that must switch. That computer must already be paired with the chosen hub.
Moving an existing fleet's hub to the joining computer is a hub move; use
`ck hub move` to move the shared data instead of treating pairing as a data copy.
If `hub show` says `pair with <name> to reach the hub`, pair with that computer
next. This can happen when you first pair with another member of a fleet.

## 4. Daemon config

Both machines run the fed-module supervised, with managed storage and the
`fed:` prefix reservation. In `subc.jsonc`:

```jsonc
{
  "version": 1,
  "storage": { "backend": "sqlite" },          // REQUIRED: fed-module refuses to run without managed storage
  "modules": {
    "callosum": {                             // module_id — storage/lease/audit all key off this
      "program": "~/.local/share/cortexkit/bin/ck-callosum",  // fleet bin dir: same binary `ck callosum` discovers
      "env": { "FED_PROFILE": "/path/to/profile.json" },
      "reserved": true,
      "reserved_prefixes": ["fed:"]            // nobody else may register fed:* ids
    }
    // serving side also lists the modules it exposes (e.g. "stub", "aft")
  }
}
```

Open the fed port on the serving side (`ufw allow 7841/tcp`). The listener
is the only non-loopback socket in the deployment; the origin side needs no
inbound rule at all.

### Start an isolated test daemon

Give a test daemon separate configuration, runtime and data directories and
a separate listening port so it cannot conflict with an existing installation:

```sh
XDG_CONFIG_HOME=/path/to/rig/config \      # holds cortexkit/subc.jsonc
XDG_RUNTIME_DIR=/path/to/rig/runtime \     # connection file appears here
XDG_DATA_HOME=/path/to/rig/data \          # managed sqlite stores (lease-guarded: two daemons must never share)
SUBC_PORT=0 \                              # ephemeral; or pin one that is NOT the prod daemon's
subc-core
```

`SUBC_PORT=0` picks an ephemeral port and writes it into the connection
file, which is how consumers find the daemon — nothing needs the number in
advance. Pin a port only when a client outside the test setup must reconnect
across daemon restarts.

On macOS, use a copy or hard link named `ckdev-subc`, not `ck-subc`, for a
test daemon. macOS shows the executable's name in process listings, so the
`ckdev-` prefix distinguishes test processes from installed ones.

## 5. Verifying

Watch the origin daemon's log for the re-export registration:

```
module registered module_id=fed:<serving-fp>:stub ...
```

Then run the acceptance driver from the origin machine:

```sh
FED_WAN_CONN=<origin runtime dir>/subc-connection.json \
FED_WAN_MODULE=fed:<serving-fp>:stub \
FED_WAN_EXPECT=<expected stub result> \
cargo test -p fed-module --test it -- wan_acceptance:: --ignored --nocapture
```

It verifies the exposed call, prints 20 latency samples, and checks for the
typed `fed_not_exposed` refusal.

Health: `supervisor.health_probe` on `callosum` returns per-peer
tunnel state (`dialing` / `awaiting_dial` / `established` / `closed:<why>`)
in the metrics payload; status is `failing` when every peer is down,
`degraded` when some are. Reach it with:

```sh
~/.local/share/cortexkit/bin/subc-probe \
  --subc ~/.local/share/cortexkit/run/subc-connection.json \
  --health-probe callosum
```

`subc-probe` is NOT on `PATH` — invoke it by full path — and `--subc` is
mandatory, so the bare `subc-probe --health-probe <id>` form does not run.
A device-removal bus outage also degrades health with reason `bus_unreachable` once publishes fail continuously for 60 s; the next success clears it.

Refused inbound handshakes are silent on the wire (zero bytes, no per-refusal
log) and never degrade health, but they are counted: at most once a minute
the log carries one INFO line on target `runtime` like `inbound handshakes
dropped in the last minute: 7 (msg1 rate 5, source half-open 2, global
half-open 0) from 2 sources`, and the health payload carries lifetime totals
per reason (`inbound_handshakes_dropped_msg1_rate`,
`inbound_handshakes_dropped_source_half_open`,
`inbound_handshakes_dropped_global_half_open`) plus the last refusal time
(`inbound_handshakes_last_drop_unix_ms`, null when none). The line and the
payload carry only numbers, never an address. When a phone cannot connect
directly, these tell whether the limiter dropped it.

## 6. Partition behavior (what you will see)

- Serving daemon dies → origin sees transport loss immediately; a silent
  drop (packet-level cut) is reaped within 3× the peer's keepalive interval.
- On teardown the origin fed-module withdraws every `fed:<fp>:*` provider:
  open routes get GOODBYE, `route.open` returns `unknown_module`, in-flight
  calls fail with `fed_partition`.
- The dialer redials with backoff (1 s → 60 s, ±20 % jitter). Link restore
  needs no operator action; the catalog re-registers on the next snapshot.

Testing a partition for real: `ufw deny` does NOT cut an established
session (conntrack-established flows bypass new deny rules). Use raw
packet drops on the serving side:

```sh
iptables -I INPUT 1 -p tcp --dport 7841 -j DROP
iptables -I OUTPUT 1 -p tcp --sport 7841 -j DROP
# ... observe reap on the origin ...
iptables -D INPUT 1 && iptables -D OUTPUT 1
```

## 7. Confidentiality spot-check

On the serving machine, capture during a call burst and grep for anything
that should be inside the tunnel:

```sh
tcpdump -i any -w /tmp/fed.pcap "tcp port 7841" &
# run the acceptance driver, then:
tcpdump -r /tmp/fed.pcap -A | grep -ciE "<tool name>|<result text>|fed_not_exposed"
# must print 0
```

## 8. Teardown

Stop the daemons (they own the module processes), then remove any temporary
test directories. The managed store keeps the device incarnation and effect counters —
delete it only if you intend to reset the device's federation identity
state (a fresh incarnation is minted on the next start; peers treat it as
a new effect scope, which is safe but discards duplicate-refusal memory).

## Verifying the audit chain

`ck callosum audit [--store /path/to/store.db]` prints the latest 100 rows
read-only, with readable minute/count/latency fields for `read_summary`.
Without `--store`, it uses `FED_STORE_PATH`, then the usual data-home store.
Use the independent verifier below to check integrity; listing is not verification.

Successful allowed pure reads no longer produce one `allowed` row per call.
They produce a `read_summary` per peer/module/operation/UTC minute. Mutations,
every refusal, errors, ambiguous outcomes, replays, subscriptions opening/ending,
pairing, roster and all other existing events remain individual and unchanged.
Summary JSON detail carries `minute_start_unix_ms`, successful `call_count`,
`error_count` (errors remain individual and are **not** included in call_count or
latencies), `errors_recorded_individually`, and min/max/total latency in ms.
The peer/module/tool columns remain meaningful; empty incarnation and seq=0
mean there is no individual effect to look up. Successful reads drop individual
effect IDs, completion timestamps and latency samples, not any bodies (which
were never recorded). See fed-wire §8.4 for the exact field contract.

Counts are in memory until the minute boundary, drain or shutdown. **Accepted
crash loss: at most the open/closing minute's acknowledged read counts, because
reads change nothing.** Counting is acknowledged before terminal handoff;
later minutes wait behind closed-minute commits, so a stalled writer cannot
accumulate several volatile minutes of successful terminals. A closing minute
remains at risk until its commit finishes; queued reads have not yet delivered
success to their caller.
The accumulator caps at 1,024 distinct keys; reaching the cap flushes early.
The input queue also caps at 1,024 and backpressures rather than discards.
Capacity/drain/shutdown or a delayed completion crossing a minute boundary/clock
adjustment can produce partial rows for a key/minute: SUM counts
and total latency, MIN/MAX the latency bounds. Error-only buckets have zero
successful calls. All summaries go through the single hash-chain batch writer,
with unchanged v3 hashing; no migration is required. Audit append failures are
logged loudly and should be investigated just like failures of individual rows.
Summary batches are retained and retried, backpressuring later reads while
individual mutation/refusal writes continue on their unchanged paths.

For call volume, add SUM(json_extract(detail, '$.call_count')) for read_summary
to the appropriate historical `allowed` counts; COUNT(*) now measures rows,
not calls. Health's days-actually-kept still uses the oldest retained audit
timestamp, with summaries dated at minute start rather than their later flush.
The 30-day policy and the warning when the size cap cuts into it are unchanged.
At 6,000 reads/minute across three devices and one operation, this is three
rows/minute rather than 6,000. Successful-read **auditing** does no per-call
store I/O/locking; admission still reads the serving ledger.

Serving refusals that have audit rows keep one row per refusal. Read the reason
with `json_extract(detail, '$.code')` on rows where `json_valid(detail)` is true.
For example, a share-call
refusal still has `decision = 'refused'` and `outcome = 'error'`; `detail` now
identifies the `fed_*` code. Framed forwarder refusals that already recorded a
payload length include it as `payload_bytes` in the same JSON object. Older
rows are unchanged. The `runtime`, `forwarder` and `subscription` INFO logs
give the peer, module, operation (when known), and code, without arguments,
result bodies or payloads.

`scripts/verify-audit-chain.py` verifies the `fed_audit` hash chain in a live
store, checking TWO independent properties and reporting them separately:

- **payload integrity** — each row's hash is RECOMPUTED from its contents and
  compared against the stored `row_hash`, per `hash_version` (v1, v2 and v3 have
  different preimages; v2 and v3 both exist in live data today).
- **link continuity** — each row's `prev_hash` matches the previous row's stored
  `row_hash`, plus the checkpoint seam after a prune.

The script implements the schema's hash rules independently of the daemon's
`verify_audit_chain`, so a bug in one implementation is less likely to be
repeated in the other.

    python3 scripts/verify-audit-chain.py              # deployed daemon's store
    python3 scripts/verify-audit-chain.py /path/to/store.db

Exit codes: `0` chain intact, `1` a problem was found (payload mismatch, link
break, seam break, or an unsupported `hash_version`), `2` REFUSED — the script
could not prove it is able to detect a break, so it makes no claim either way.

Link continuity alone does not verify the payloads. If a row's `decision` or
`outcome` changes but its `row_hash` stays the same, every link still matches.
Recomputing each row's hash catches changes to its contents.

**Run it before the first retention prune.** The prune seals a boundary hash and
roots all later verification at that seal, so a break below the boundary becomes
permanently undetectable once it runs. That window closes exactly once.

**The positive controls are built in and cannot be skipped.** The script injects
four separate mutations into in-memory copies of the real rows and requires each
to be detected before it will print a verdict; otherwise it exits 2. A checker
reporting "0 breaks" is otherwise indistinguishable from one that cannot detect
breaks at all.

    payload mutation in a hash_version 2 row
    payload mutation in a hash_version 3 row     (separate: the preimages differ,
                                                  and a v3-only control would pass
                                                  against a broken v2 path)
    mutation of the FINAL row's row_hash         (nothing links to the last row,
                                                  so a link walk is blind to it)
    mutation of a prev_hash                      (the link check)

A hash version ABSENT from the store being checked has its controls run on a
fixed, independently encoded vector instead, and the output says so ("no
hash_version 2 row in this store; its controls run on a fixed vector"). Current
writers emit only v3, so every fresh store, and every store whose v2 rows were
pruned, takes that path; the v2 code still has to be proven because an older
store copy carries v2 rows. A store with fewer than 3 rows is still refused.

The controls walk first to establish a baseline and compare only NEWLY-seen
breaks, so a store that ALREADY has a genuine break does not make the control
fail and silence the tool on the one occasion it matters most.

Include the `-wal` and `-shm` sidecars when copying a store in WAL mode. The
script opens `mode=ro`, which can fail if a required sidecar is missing.

A copy made with `.backup` lands in WAL mode WITHOUT sidecars, so `mode=ro`
refuses it. Run `PRAGMA journal_mode=DELETE;` on the COPY (never the live store)
before verifying it.

## More than one .lease file in the store directory

The store lease is keyed on MODULE IDENTITY, not on the database file path:
`fnv1a_hex(module_id \x1f backend \x1f scope_key)` names the file. So a module
rename leaves the OLD identity's lease behind, and both files sit in one
directory against one database. If a module once named `subc-federation` is now
named `callosum`, for example:

    7c73b5ee23670d04.lease   module_id "callosum"          <- live
    fdf596b6493749bf.lease   module_id "subc-federation"   <- orphan

**Do not delete the orphan.** It is inert (nothing holds it) and removing it
fixes nothing — the hazard is the identity-derived key, not the leftover file.

**The hazard it demonstrates**, which matters for offline ceremonies: a tool
invoked with the WRONG OR OLD module id acquires a DIFFERENT lease and believes
it holds exclusivity, while the running daemon holds its own lease on the SAME
store.db. Two writers, each correctly convinced it is alone, contending on
different names for one file. This is why the offline-ceremony procedure requires
the daemon STOPPED and requires tools to derive coordinates from config rather
than from operator input.

If you see more than one, identify the live one by module id rather than by
timestamp (a rename can leave the orphan newer than the survivor if the old
identity ran more recently):

    python3 -c 'h=0xcbf29ce484222325
for b in ("callosum\x1fsqlite\x1fdefault").encode():
    h^=b; h=(h*0x100000001b3)&0xFFFFFFFFFFFFFFFF
print(f"{h:016x}.lease")'

## Re-keying a paired local peer

**A re-key is a machine rename, and nothing in this system can tell otherwise.**
The Noise static key IS the per-machine identity here — there is no durable
object that outlives it and says "same machine, new key". Two things look like
one and neither is: `fed_identity.incarnation` is a property of the STORE (it
dies on a store recreation and survives a genuine re-provision, wrong in both
directions), and `device_binding` is keyed on the static itself.

So **only the operator can assert continuity across a rotation.** The old and
new keys have no cryptographic or durable relation, which is why the procedure
below is a ceremony rather than an automatic migration, and why any external
system binding an identifier to a machine here must take an operator action to
rebind it after a key change. That is a design cornerstone rather than a
limitation to engineer around: an automatic rebind would be a system asserting
something it cannot know.

A device that regenerates its identity — for example, an app reinstall clearing
the iOS Keychain, a wiped store, or a fresh keygen — becomes a **different peer**. Editing
`public_key_hex` in the profile is necessary but not sufficient: the profile is
not the trust authority, the `roster` table is, and the profile→roster migration
is a one-shot that has already run. The daemon refuses the new key with:

```
accepted peer <fp> has no roster authority; refusing connection
```

and the peer reads `fed_suspended`.

### Do this

```
# 1. Update public_key_hex for that peer in the profile (expose list unchanged).

# 2. Open a pairing window; prints the verify code for the NEW key. For a
#    machine peer, replace --class phone with --class computer and add
#    --peer-machine-id <its id> to bind its id as well; a
#    re-pair without it clears any id bound before. If the OLD key's row holds
#    that same id, the confirmation refuses until the old row is retired
#    (below), so retire it first when binding the id.
ck callosum pair <profile> --peer <name> --class phone --window 300 --store <store.db>

# 3. Confirm by typing the code back. A bare yes/no is refused by design.
ck callosum pair <profile> --peer <name> --class phone --window 300 \
    --confirm-code <code-from-step-2> --store <store.db>
```

`--store` may be replaced by the `FED_STORE_PATH` environment variable.

No restart is required. The roster poller re-reads durable rows every
`DEFAULT_KEEPALIVE_MS` (15s) and publishes them into the live authority, so the
peer starts admitting within about 15 seconds. Other peers are untouched, which
is the reason to do this rather than wipe and re-migrate.

### Retire the old key after re-keying

After step 1, the old key is no longer in the profile. Once the new key has
paired successfully, list the durable roster with the profile path available to
the CLI (both commands default to `--store`, else `FED_STORE_PATH`, else the
daemon store, and to `FED_PROFILE`, else
`~/.config/cortexkit/fed-profile.json`; the `FED_PROFILE=` and `--store`
overrides below are optional when those defaults already point at the right
files):

```
ck callosum roster list --store <store.db>
```

Copy the old key's full `peer_pubkey_hex` and its `roster_version` from that
output. The `profile_peer` column must say `no` for the key being retired. Then
retire that exact row with the version you just inspected:

```
ck callosum roster retire \
    --pubkey <old-peer_pubkey_hex> --expect-version <roster_version> \
    --store <store.db>
```

The pinned version makes a stale listing refuse if a concurrent pairing changed
the row. Run `roster list` again and retry only after confirming the replacement
row is still the retired key and is not configured. Retirement removes the roster
row and its supersession watermark together, but intentionally leaves any
rendezvous tombstone in place because a permanent ban is not a trust grant.

Retirement also appends one line to `<store-dir>/roster-retirements.jsonl`,
beside the store, before the deleting transaction commits. That file is what
lets a later `trust import` (see "Restoring trust from a backup") re-apply the
retirement when the restored snapshot predates it: the snapshot carries the
old row and nothing saying it was removed, so without the journal a restore
would hand the retired key its trust back. Do not delete or edit the journal;
a re-pair of the same key appends its own line, and the last line per key
wins. Limit: on total machine loss the journal is restored from the same
generation as the store and carries the same gap; only a store replacement on
a surviving machine is covered.

### Do not hand-write the roster row

A re-key is structurally a first contact: no roster row for the new key, no
supersession lineage. `roster_cli_compare_and_grant_tx` therefore takes its
`expected_roster_version == 0` branch and inserts `local_verified` at version 1
with every org column NULL — which is the same shape a hand-written row would
have, and that is exactly what makes the shortcut tempting.

The difference is that the ceremony performs the expiry check, the lineage
compare, the grant, and the ceremony consumption **in one immediate
transaction**, so permanent trust cannot outlive the window that authorized it,
and a stale concurrent ceremony fails instead of double-granting. A manual
INSERT gets the row right and the invariant wrong.

### What to expect after re-keying

- `ck callosum devices --store` lists peers that re-enrolled and need re-pairing,
  not all local peers. A locally verified peer is
  deliberately absent.
- The stale roster row for the old key can be left in place temporarily. Use
  `ck callosum roster retire` after the key is absent from the profile when the
  standing local trust grant should be removed.
- The verify code is derived from both keys, so it changes when the peer re-keys.
  A cached code from the previous identity will not match.

## Restoring trust from a backup

The store is one file per machine that holds two kinds of state with opposite
restore rules: the TRUST axis (roster, supersession watermarks, tombstone
history, per-org authority, and the peer-memory tables) is human-confirmed and
unrebuildable from the cloud, so it restores; the exactly-once ledger, the
audit chain, the counters, and the store identity must NEVER restore, because
a stale copy presents past mutations as unexecuted under an incarnation peers
already hold ledger rows for, and a restored audit tip lets new rows chain
from it with a silent gap. Whole-file placement of a backup is therefore a
refusal, not a procedure.

Procedure (daemon STOPPED; the import refuses if any lease in the directory is
held):

```
# 1. Place the backup somewhere that is NOT the canonical directory.
mkdir -p /tmp/scratch && cp <backup>/store.db /tmp/scratch/store.db

# 2. Export the trust document from the scratch placement.
FED_STORE_PATH=/tmp/scratch/store.db ck callosum trust export /tmp/trust.json

# 3. Import at the canonical path. The target must have no ledger, audit, or
#    counter rows (a fresh directory, or a store that has never served).
ck callosum trust import /tmp/trust.json --into ~/.local/share/cortexkit/callosum
```

The import mints a fresh incarnation, rebuilds the tombstone cache from
history, re-applies every retirement in `roster-retirements.jsonl` beside the
target (see "Retire the old key after re-keying"), verifies the result, and
writes `trust-import.json` with the source incarnation and document digest.
Every refusal names its cause and leaves the target untouched. A machine whose
device key survived the loss of its store should re-enroll instead of importing.

Step 2 records a machine id in the trust document: the one stored in the
backed-up store (`fed_identity.machine_id`, written by the daemon that served
it), never the id of the machine running the export. A store served only by a
daemon that sent no machine id records none. Import compares a recorded id with
the importing machine's machine-id file (`<data home>/cortexkit/machine-id`,
32 lowercase hex characters) and refuses when the file is missing, malformed,
or holds a different id; a document with no recorded id is not compared. The
refusal names the recorded id. When this machine IS the restore of the machine
the backup came from, give it that id back:

```
# 4. Only if step 3 refused on the machine id. <recorded-id> is the id the
#    refusal names. adopt writes the machine-id file, which is what the
#    import compares against, so the import can run straight after it.
ck machine adopt <recorded-id>
ck callosum trust import /tmp/trust.json --into ~/.local/share/cortexkit/callosum

# 5. Start the daemon. It reads the adopted id from the file and records it
#    in the store.
```

Do not adopt the id the refusal names when this machine is NOT the restore of
the machine the backup came from: peers that paired with that machine would
then see this one under its name.

## Local prefrontal integration

The daemon catalog must register the module as `prefrontal`. Callosum sends
agent inbox notices and flow display lookups to that module ID. The local push
and remote-provider operations require the daemon-stamped
`reserved:prefrontal` caller; a request body cannot supply this identity. See
[the local caller policy](push-wire.md#local-management-caller-policy).

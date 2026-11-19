# Federation runbook — phase 1

How to stand up, verify, and tear down a two-machine federation between two
subc daemons. Everything here was executed against the reference rig
(laptop ↔ cloud test server, ~50 ms RTT) — commands are copy-adjusted, not
theoretical.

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
umbrella dispatch discovers it and subc.jsonc's program path points. The Cargo
bin is "ck-callosum" and the e2e/WAN harnesses locate it via
CARGO_BIN_EXE_ck-callosum, so the bin name is load-bearing: renaming it breaks
those harnesses at compile time, which is the intent.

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
execs `ck-callosum <cmd>`) or as `ck-callosum <cmd>` directly. This runbook uses the
`ck callosum` form; before the umbrella `ck` ships, run `ck-callosum <cmd>` directly.

`ck callosum --help` (also `-h` or `help`) lists the commands.
`ck callosum --version` (also `-V`) prints one line,
`ck-callosum <crate version> (<first 12 hex of the build commit>)`, and exits 0;
it opens no store, reads no config and touches no network or daemon, so it is
the way to confirm which build a copied binary is.

The subc wire crates and the commons crates (`cortexkit-store`,
`cortexkit-store-types`, `cortexkit-log`) come from crates.io. Only the
end-to-end rigs need a sibling checkout: they build `ck-subc` from
`../subconscious`. Keep that layout when building on a fresh box.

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

A swapped-key simulation is the MITM drill: if either profile pins the wrong
public key, the codes differ. Do not confirm or expose anything until the
operators resolve the mismatch.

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

To enable a named sharing switch for a paired computer, use its full 32-hex
fingerprint from `ck callosum devices`:

```sh
ck callosum share a6d3b4e2c34fa09b348aa2381dc06e73 claustrum/vault on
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
      "reserved_prefixes": ["fed:"]            // P2: nobody else may register fed:* ids
    }
    // serving side also lists the modules it exposes (e.g. "stub", "aft")
  }
}
```

Open the fed port on the serving side (`ufw allow 7841/tcp`). The listener
is the only non-loopback socket in the deployment; the origin side needs no
inbound rule at all.

## 4b. Starting a rig daemon (full env block)

A rig daemon must be fully isolated from any production daemon on the same
machine — same-port collision is the failure you hit otherwise (the prod
daemon typically owns 8757). Set ALL of these, every time:

```sh
XDG_CONFIG_HOME=/path/to/rig/config \      # holds cortexkit/subc.jsonc
XDG_RUNTIME_DIR=/path/to/rig/runtime \     # connection file appears here
XDG_DATA_HOME=/path/to/rig/data \          # managed sqlite stores (lease-guarded: two daemons must never share)
SUBC_PORT=0 \                              # ephemeral; or pin one that is NOT the prod daemon's
subc-core
```

`SUBC_PORT=0` picks an ephemeral port and writes it into the connection
file, which is how consumers find the daemon — nothing needs the number in
advance. Pin a port only when something outside the rig must reconnect
across daemon restarts.

Fleet rule: a process named `ck-<name>` must be a production binary from
`~/.local/share/cortexkit/bin/` or `~/.local/share/cortexkit/staging/`, so that
Activity Monitor, `ps` and the health sentinel never show a test daemon as a
production one. macOS lists a process by its executable's file name. So the
automated rigs run every binary they
spawn or name as a module `program` under a `ckdev-<name>` hard link
(`ckdev_binary` in `crates/fed-module/tests/common/binary_cache.rs`):
`ckdev-subc`, `ckdev-callosum`, `ckdev-fake-aft-stub`. The test
`ckdev_binary_guard::every_test_run_binary_goes_through_ckdev_binary` fails on
a built binary obtained without it, and `start_daemon_in` refuses a daemon or
module program without the prefix. A hand-started rig should do the same: run a
copy or hard link named `ckdev-subc`, not `ck-subc`.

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

It proves the exposed call, prints a 20-sample latency ledger, and asserts
the typed `fed_not_exposed` refusal. Reference numbers: ~0.4 ms median
federated-loopback, RTT + ~6 ms across a real WAN.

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

Kill the daemons (they own the module processes), then remove the rig
dirs. The managed store keeps the device incarnation + effect counters —
delete it only if you intend to reset the device's federation identity
state (a fresh incarnation is minted on the next start; peers treat it as
a new effect scope, which is safe but discards duplicate-refusal memory).

## 9. WAN-mutating drill (phase 2, slice G)

Proves exactly-once for a mutating tool (`aft edit`) across a real
partition. Driver: `crates/fed-module/tests/it/wan_mutating.rs` (four
`#[ignore]` tests, run in this order). Rig setup is §2–4 with two
changes: the serving daemon supervises real `aft` (not the stub) and the
serving profile exposes `{"module":"aft","tool":"read"}` and
`{"module":"aft","tool":"edit"}`. Callosum supplies the route's harness
from the roster class; the serving module must admit the appropriate `fed-phone:`,
`fed-sim:`, `fed-app:`, `fed-computer:` or `fed-unknown:` prefix with its intended trust posture.
Seed the serving
project root: `wan-counter.txt` containing `wan-counter: 0` and a
sentinel file for the partition step.

1. **Latency ledger** (`wan_mutating_latency`): 20 pure reads then 20
   sequential edits through the re-exported module. The mutating lane
   pays two extra fsyncs (origin intent + serving outcome) and the
   ledger admission on top of one RTT; expect single-digit ms over the
   pure median on the same link.
2. **Partition mid-effect** (`wan_partition_edit`): arm
   `iptables -I OUTPUT 1 -p tcp --sport 7841 -j DROP` on the box, then
   run. The serving side receives the call and applies the edit, but the
   terminal cannot come back: the origin fails the local call with
   `fed_partition` and prints the effect id. Keep it for steps 3–4.
3. **Reconciliation** (`wan_effect_status`): remove the DROP rule, wait
   for redial + reconnect (backoff starts at 1 s), then query the local
   `fed.effect_status` op with the printed effect id. Expected:
   `status:"recorded"` carrying the real aft outcome — the origin's
   send-log settled from the serving ledger during recovery
   reconciliation.
4. **Dedup retry** (`wan_raw_retry`): re-send the SAME effect id through
   a raw fed session (the test speaks fed-wire directly). Expected: the
   recorded terminal replays byte-identical, and on the box the file
   hash and mtime are unchanged while the audit chain shows
   `replayed` (not a second `allowed`+`settled`) for that seq. Stop the
   origin daemon first if it holds the peer slot: the serving side
   admits one session per peer key, and a competing live session makes
   the raw hello lose the tie-break (`early eof` at hello).

Evidence to collect: the two `[wan-latency]` lines, the
`[wan-partition]` effect id, the `[wan-status]` recorded JSON, the
`[wan-retry]` replay body, plus on the box `md5sum` + `stat` of the
edited file before/after the retry and
`SELECT decision, outcome FROM fed_audit WHERE seq=<seq>` showing
exactly one `allowed`/`settled` pair and one `replayed`.

## 10. Relay + dormant drills (phase 3, slice H)

Run against a deployed rendezvous Worker (dev: `subc-rendezvous-dev`, whose
config is in cortexkit-cloud; ask CLOUD to deploy it) plus the two-daemon rig. The rig here
is a temporary cloud VM ("the box") and the laptop; both enroll under one dev
account (`ck callosum enroll ... --fake-verifier --dev-operator-secret @<secret-file>`).
There is no standing box: create one for the drill, and delete it when the
drill is done. A powered-off cloud server is usually still billed, so stopping
it is not enough.
Enrollment also creates a separate `push-seal.current` module secret. It is the
private X25519 key for decrypting notification payloads, not the device's
federation transport identity. Every enrollment, re-enrollment included,
generates a fresh one and replaces the vault item after confirmation. Staged and
retained keys use `push-seal.<first-52-public-hex>` items. Losing one costs notification
authorship until the device is re-enrolled, but does not change the federation
identity pinned by peers.
The box has no IPv6 route the laptop can reach, so give the laptop's
origin-profile the box peer a static `"address": "<box public IPv4>:7841"` for a
non-degenerate DIRECT baseline (hand-edit the JSON — `ck callosum add-peer` refuses
to update an existing peer). Open the box's fed port for the direct baseline:
`ufw allow 7841/tcp` (keep the box's firewall default-closed and open only this
port, even for a short-lived drill).

**Forcing relay.** With a direct path established, cut it with
`iptables -I INPUT 1 -p tcp --dport 7841 -j DROP` and
`iptables -I OUTPUT 1 -p tcp --sport 7841 -j DROP` on the box (ufw won't cut an
established conntrack flow). The direct session reaps `Stale` after the
staleness window (~3× the keepalive), then the box (lower-pubkey initiator)
issues a relay grant and both sides redeem a pipe. The health probe above
shows `carrier=relay` once established.

1. **Direct → relay fallover** (also the live floor for the G1.5 relay dialer).
   Establish direct (`carrier=direct`), DROP 7841 both directions, watch the
   `Stale` reap → relay fallover (`connected to <peer> via relay websocket
   (pipe …)`), re-export re-registered, `carrier=relay`. Prove function: a
   federated `aft read` of a seeded file over the relay carrier returns exact
   content. Evidence: the reap-reason log line, the relay pipe id, the read
   body, `carrier=relay`.
2. **Exactly-once over relay** (phase-2 §9 replayed on the relay carrier). Same
   four steps as §9, with two relay-specific changes: the partition is armed by
   blocking the box's OUTBOUND 443 (over relay the data plane rides the box's WS
   to Cloudflare:443, so the §9 `--sport 7841` cut does not apply — OUTBOUND-443
   gives the same asymmetry, edit delivered+applied, terminal dropped), and the
   dedup retry is cross-carrier: the effect is recorded over relay, then retried
   over direct to `box:7841` (raw fed-wire, origin daemon stopped). Byte-
   identical replay + unchanged box file (md5+mtime) + audit `1 allowed / 1
   settled / 1 replayed` proves the ledger identity (Noise key + incarnation +
   seq) survives the carrier flip.
3. **Dormant reconnect vs grace-expiry** (F2b R3) and **revoke during
   dormancy** (F2b R4). Mint genuine relay 4000-idle closes by lowering the dev
   Worker's `RELAY_IDLE_TIMEOUT_MS` below the keepalive cadence (e.g. 4s idle vs
   5s keepalive) and redeploying — the pipe then fires a real 4000 (→
   `TransportClosed{Some(4000)}` → `classify_close(RelayWs,4000)` → Dormant) on
   every quiet window. To HOLD one dormant window open (for R3/R4 assertions),
   drop the box's outbound 443 ON the 4000 (its control-WS dies → `relay_open`
   returns `target_offline` → the peer can't be re-dialed → dormancy holds); the
   drop lands during the dormant window so it cuts no live pipe (dormant, not
   partition). R3-A (reconnect-first, `reconnect_grace_ms` long): the re-export
   stays registered mid-dormancy (`catalog.list` on the box shows it) and the
   session resumes with no `closed:dormant_grace_elapsed`. R3-B (grace-first,
   `reconnect_grace_ms` short + held window > grace): the grace-elapsed path
   fires (`peer … left dormant: dormant reconnect grace elapsed`, health
   `closed:dormant_grace_elapsed`, re-export withdrawn = catalog 2→1), then a
   fresh session re-registers. R4 (`POST /v1/device/revoke` while dormant): the
   peer goes Dormant→Tombstoned, the re-export is withdrawn, and re-entry is
   REFUSED with a typed `fed_tombstoned` even when the peer is fully reachable,
   surviving a daemon restart (store-persisted tombstone). Exactly-once holds
   through continuous flapping: driving mutating edits through the 4000-storm
   yields zero double-allocations, zero dedup duplicates, zero stuck
   intent/sent.
4. **Re-handshake cost + double-NAT.** Re-handshake: mine the close→connected
   interval from the box (initiator) log under the 4s-idle flap for the WARM
   dormant-resume number, and time fresh daemon starts (boot → re-export
   registered) for the COLD full-establish number. Double-NAT: block 7841 both
   directions so neither peer has a dialable direct candidate (assert positively
   — external `nc` to `box:7841` times out, `carrier=relay` is the only
   established path), then run `aft read`+`edit` over the relay-only path and
   confirm on the box's RelayDO metering (`/v1/debug/pipe/:id`, dev only) that
   real bytes flowed both directions.

Reset `RELAY_IDLE_TIMEOUT_MS` back to 10 min and redeploy after the drills —
the short idle is a dev-Worker constant artifact; the production timer never
fires on a keepalived pipe (keepalives reset it well inside 10 min). Revert the
rig-only profile edits (`reconnect_grace_ms`, `keepalive_interval_ms`, the
static box `address`), clear the box iptables/ufw rules, and re-close `7841`.

## 11. Phase-3 relay defect ledger

**Verdict.** The relay path is production-shaped. Against a deployed rendezvous
Worker and a real two-machine rig it survives partition (direct fails over to
relay automatically and the re-export follows), holds exactly-once for mutating
effects across a carrier flip and through 1044 real dormancy cycles with zero
violations, revokes a device immediately and durably (reachable peers are
refused with a typed error that survives a restart), and carries real tool
traffic in the double-NAT home-user case where relay is the only path. Reconnect
budgets are quantified: ~1.5 s to resume a dormant relay session (warm), 3-7 s
for a cold full establish on daemon start (the number the CK app should surface
as a connection-progress state on laptop-reopen, not pretend is instant). The
drills found and fixed four real defects — a relay handshake race, a client-side
session split-brain, harmful grant-refresh churn, and a revoke-path DO
re-entrancy plus a 30-minute revocation-bypass window — all before any drill
passed, which is the campaign's return on the standing WAN box.

Four real defects surfaced by the live H drills before any drill passed —
each fixed at root cause with a regression pin. Discovery order:

1. **relay_ready barrier** (`05e9ee7`).
   - *Symptom:* every relay dial failed deterministically (box→4008
     `relay_hello_required`, laptop→4005 `peer_closed`).
   - *Mechanism:* the dialer sent Noise msg1 before the RelayDO finished async
     PoP auth of both sides; a binary frame arriving pre-auth closed the pipe.
   - *Fix:* the RelayDO emits a plain `relay_ready` to both authenticated
     sockets at the both-sides-authenticated branch, before bridging; the Rust
     dialer waits for it after `relay_hello` and before Noise. `relay_ready` is
     an untrusted timing signal only — Noise IK stays the sole authenticity
     gate. Coordinated cut (WsCarrier treats a text frame as fatal, so DO +
     dialer cut together).
   - *Pin:* in-crate `rdv_relay` e2e drives the barrier through the spec-derived
     server framing; the live workerd floor is drill 1.

2. **client-side relay split-brain** (`da0a977`).
   - *Symptom:* a relay session dropped ~20-30 s after establishing; the manager
     reported `Failing` and redialed new pipes while the original stayed alive.
   - *Mechanism:* `sleep_after_failed_dial` consumed a `PeerControl::RelayGrant`
     during dial-backoff via a THROWAWAY local `active` slot. The RelayGrant arm
     fully activated the session (spawned the driver, installed the
     `SessionHandle` into `PeerLink`, registered the re-export), then the local
     `active` was dropped on return — dropping `ActivePeerSession` detaches (not
     aborts) the tokio task, so bytes kept flowing while `ConnectionManager.active`
     stayed `None`.
   - *Fix:* `sleep_after_failed_dial` returns `Option<RawConnection>` and the
     RelayGrant bubbles to the outer active-owner install path (mirroring
     `next_connection`). Guard: `log::error` if `link.session.current().is_some()`
     while `active` is `None` (cannot false-positive — `current()` is `Some` only
     in Active).
   - *Pin:* `ActivePeerSession` doc comment records drop=orphan-not-close; the
     6-minute live survival drill (same pipe stable, zero re-dials/guard-fires).

3. **grant-refresh churn** (`da0a977`, same commit).
   - *Symptom:* after the split-brain fix, 6 spurious relay re-dials at a regular
     48 s cadence.
   - *Mechanism:* G2's `relay_grant_refresh_due_ms` fired at 4/5 of the 60 s
     grant TTL and re-requested a grant; the RelayDO mints a NEW pipe per grant
     (no extend op), which only the refreshing side dialed → ReadyTimeout, and
     the churn eventually 4005'd the original pipe.
   - *Fix:* deleted the grant-refresh path entirely (209 lines). A redeemed pipe
     lives on the RelayDO's 10-min idle timer (reset by keepalives), not on grant
     expiry; the grant token is consumed once at redemption and nothing extends
     it. Dead sessions are handled by reconnect/recovery.
   - *Pin:* both refresh tests removed; the clean 6-min survival drill (same
     original pipe past the 60 s TTL) is the gate. Docs corrected in
     `phase-3-plan.md` and `rdv-wire.md` §7.3.

4. **revoke re-entrancy + concurrent-grant TOCTOU** (`991eab7`).
   - *Symptom:* `POST /v1/device/revoke` returned `Subrequest depth limit
     exceeded` under concurrent pipe open/close load (the tombstone still landed).
     Plus a latent up-to-30-min revocation-bypass window.
   - *Mechanism (A):* `revokeDevice → closeAndRevoke` looped a device's
     `live_pipes` calling `RelayDO.revoke_device`, whose `closePipe` called
     `detachLivePipe` BACK into the same AccountDO (A→B→A). Under concurrent load
     this stacked past the DO subrequest depth limit. *(B):* `handleRelayOpen`
     checked liveness, then awaited cross-DO `init_pipe` (which OPENS the input
     gate), then inserted `live_pipes` — a revoke interleaving at that await left
     a live pipe for a revoked device with a pre-bump token_version, working
     until `revalidatePipe` caught it (`RELAY_REVALIDATE_MS` = 30 min).
   - *Fix (A):* `closePipe` takes `notifyAccount` (default true); `revoke_device`
     passes false and the AccountDO deletes its own `live_pipes` rows directly.
     *(B):* re-check both devices are live immediately before the INSERT with NO
     await between recheck and INSERT; retire the pipe (`retire_pipe`, 4004 gate
     kills its tokens) + typed refusal if either was revoked. Revoke response
     reports truth (cleanup failure logs but returns 200 — tombstone already
     durable).
   - *Pin:* four non-vacuous tests — N=300 sequential-loop regression (a
     `Promise.all` rewrite would reintroduce the depth blowup), broadcast-before-
     cleanup ordering (inject cleanup failure), deterministic TOCTOU-abort (real
     revoke fired at the `init_pipe` await), self-heal (revoke after INSERT).
     Live-verified: revoke under 4s-flap with 26 accumulated pipes → HTTP 200,
     zero depth errors, R4 re-pass.

**Drill-pass matrix.** 1: direct→relay fallover + functional read (G1.5 live
floor discharged). 2: exactly-once mutating over relay, cross-carrier dedup
(recorded relay, replayed direct, file unchanged, audit 1/1/1). 3: R3-A
(re-export retained through a held dormant window), R3-B (grace-elapsed path +
withdrawal + fresh re-register), R4 (revoke→tombstone, reachable-refused,
restart-durable), plus 17 mutating effects through 1044 real 4000-idle closes
with zero exactly-once violations. 4: warm relay re-handshake p50 1.5 s (N=31,
p99 1.79 s) / cold full establish p50 5.7 s (N=5); double-NAT relay-only
`aft read`+`edit` with positive no-direct-path assertion + RelayDO byte
metering.

**Residuals and deferred (consciously left open).**

- *Diagnosability — silent failed direct dial* (note #553): a failed direct TCP
  dial (`runtime.rs` ~1639) does a bare `continue` with no log line, so the
  direct→relay fallover ordering is not observable from the daemon log (the
  double-NAT no-direct premise had to be proven externally with `nc` + iptables
  + `carrier=relay`). Cheap fix — a `log::debug` in the timeout/Err arm.
  Batched to the pre-cutover hygiene pass; zero correctness impact.
- *Release-profile warning + CI gap* (note #532): `session.rs` imports
  `parse_header`, used only under `#[cfg(debug_assertions)]` / `#[cfg(test)]`, so
  a `--release` build warns `unused import`. CI's `clippy --all-targets` runs the
  dev profile (tests compiled) and never catches it. Fix: gate the import to its
  actual use, and add a release-profile lint gate to CI. Batched with #553.
- *Cold-establish sample size:* the cold full-establish number is N=5 (p50
  5.7 s, range 3.1-7.1 s). The variance is inherent to cold RelayDO/AccountDO
  spin-up + discovery propagation, not sampling noise, but it is not a tight
  distribution. The warm reconnect number (N=31, p99 1.79 s) is tight. Drill-3's
  1044-cycle logs were rotated away by store-wipe restarts before mining, so the
  warm number is a fresh N=31 rather than the full 1044 sample.
- *Scope boundary:* the drills ran against the dev rendezvous Worker
  (`FakeVerifier`, dev-operator-secret enrollment) on a personal Cloudflare
  account. Production posture (a CortexKit-org account, real JWKS verification,
  relay GA capacity/limits) is Phase-3b, not covered here. CKCRED account
  integration (real login, the account-linking token audience check — note #543)
  is likewise out of scope for the fed drills.


## 12. F3 exactly-once drills (Wave E)

Prereqs: both ends on the SAME fed master (≥ `ab3216b`) and the subconscious
frozen rev (`f4c66051`, wire v2) — release builds of `fed-module` and `ck-subc`
on box and laptop. Fresh stores + fresh enrollment on both ends (the send_log
epoch columns and the required HELLO `ledger_epoch` want a known-clean state;
wipe `<rig>/data`, re-enroll a fresh account per §10's procedure). Dev
rendezvous worker unchanged (F3 never touched `workers/`). Box: `ufw allow
7841/tcp` for direct-path drills; port re-closed at teardown.

Evidence sources per drill: origin `send_log` (`state`, `peer_ledger_epoch`
columns), serving `dedup_ledger` + `ledger_meta` (epoch), `peer_epoch_poison`
table, `fed_audit`, daemon logs (`RUST_LOG=fed_module=debug`), and
the health probe in §5 for gate/poison health.

The store lives at `$XDG_DATA_HOME/cortexkit/<module_id>/store.db` (the
daemon derives the path from the module id and hands it over on HELLO_ACK;
fed-module does not choose it). READ IT READ-ONLY, WITH THE DAEMON RUNNING:

```sh
sqlite3 "file:$HOME/.local/share/cortexkit/callosum/store.db?mode=ro" \
  "SELECT state, COUNT(*) FROM send_log GROUP BY state;"
```

`?mode=ro` is not politeness — the daemon holds a single-writer lease, and a
plain `sqlite3 <path>` opens read-write, which creates sidecar files as a side
effect of a "read". Read-only also refuses outright on a store whose `-wal`
and `-shm` are absent, which is the signal described under E2.

**E1 — store-recreation honesty (audit finding I-1).** Establish, run a few
mutating edits, arm a partition (box outbound 443 drop for relay, or 7841
iptables for direct) mid-effect so one effect remains `intent`-unsettled. Stop the
box daemon, DELETE the box store.db (recreation → fresh epoch), restart,
release the partition, reconnect. PASS: origin classifies the outstanding
effect `ambiguous` (send_log state), NEVER `not_sent`; health shows the
mutating gate closed until reconcile completes; a fresh mutating call then
flows. (Pre-F3 behavior: false `not_sent` — double-execution on caller retry.)

**E2 — rollback poison tripwire (design §9.3).** Establish, run mutating
edits to seq N, snapshot the box store (see below), run more edits to seq N+k
(settled, watermark advanced), stop the box daemon, restore the OLD snapshot
(same epoch, missing N+1..N+k), restart, reconnect.

> SNAPSHOT AND RESTORE THE WHOLE STORE DIRECTORY, NEVER `store.db` ALONE.
> The store is four files: `store.db`, `store.db-wal`, `store.db-shm`, and the
> `.lease`. The WAL holds committed rows not yet folded into `store.db`, so a
> lone `cp store.db` is missing its tail from the instant it completes — the
> snapshot would sit at some point BEFORE seq N and the drill would no longer
> be testing the interval it claims. Restoring a lone `store.db` is worse: an
> old main file left beside the live newer `-wal` is an inconsistent pairing.
> Stop the daemon first and copy the directory; a clean shutdown folds the WAL
> in and removes the sidecars, which is why a correctly-stopped store has only
> `store.db` and `.lease`.
>
> If the directory holds MORE THAN ONE `<hex>.lease` file, the extras are
> orphans from a module rename: the lease name is derived from the module id,
> not from the database path, so the pre-rename id left its own file behind
> (the deployed computer carries `fdf596b6493749bf.lease` from `subc-federation` beside the
> live `7c73b5ee23670d04.lease` for `callosum`). Do not delete them, and do
> not read "a lease file exists" as "the daemon is running": the live one is
> whichever a running process holds open (`lsof`), and an offline tool must
> use the CURRENT module id or it will acquire the orphan and believe it is
> alone while the daemon writes the same file. `trust import` refuses when
> ANY lease in the directory is held, for exactly this reason.
>
> To snapshot WITHOUT stopping the daemon, do not copy files at all: take the
> snapshot through SQLite so it is transactionally consistent and complete,
> `sqlite3 "file:<dir>/store.db?mode=ro" ".backup <copy>"`. Read the copy
> with a PLAIN open (it lands in WAL mode without sidecars, so `?mode=ro`
> refuses it with error 14; a read-write open on your private copy just
> creates them). A `cp` of the
> four files while the daemon writes is not atomic across them, and a `cp` of
> `store.db` alone reads a STALE snapshot that `integrity_check` passes -- it
> fails as a wrong answer about the store, never as an error (a fleet seat read
> a v5 store back as v4 this way and for a minute believed the daemon had not
> migrated).
>
> That also makes `?mode=ro` AMBIGUOUS on a snapshot: read-only cannot create
> the `-shm` it needs, so it refuses BOTH for a cleanly-stopped complete store
> and for an incomplete copy. The discriminator is whether the daemon was
> stopped first, which the check cannot see. Verify a snapshot by ROW COUNT
> against the source (`fed_audit` is the sensitive one — it grows continuously,
> while `fed_identity`, `roster` and `dedup_ledger` all read correctly from a
> copy missing its tail).

PASS: origin sentinel
query hits a same-epoch complete-miss → `FED_LEDGER_EPOCH_POISON` log line,
row in origin `peer_epoch_poison` (survives an origin daemon restart —
assert), misses classify ambiguous, watermark does NOT advance past the
contradiction, health shows the poisoned epoch. Then: wipe the box store
fully (fresh epoch) → reconnect → traffic resumes (poison keys the OLD epoch
only).

**E3 — deadline-mid-mutation truth (audit finding H-3).** Issue a mutating
call with a small `deadline_ms` against a serving op that takes longer (big
aft edit, or a near-cap body). PASS: origin consumer receives `fed_deadline`
WITH effect id; origin send_log row stays `intent` (unsettled), watermark
unmoved; serving keeps the dispatch to its own terminal and records it;
after reconnect/reconcile, `fed.effect_status` serves the REAL outcome and
the row settles `recorded`. (Pre-F3: the fed_deadline terminal durably
settled the row and advanced the watermark — divergence.)

**E4 — dormancy × gate flapping (regression + gate cycling).** §10 drill-3
rig (worker `RELAY_IDLE_TIMEOUT_MS=4s` < keepalive 5s) for ~15 min of
continuous 4000-idle flaps with a mutating probe stream. PASS: exactly-once
matrix holds (0 double-allocations, dedup rows exact, file marker single),
zero stuck send_log rows, zero orphaned-guard log lines, gate
closes/reopens per flap without wedging (health never stuck closed after
recovery completes).

**E5 — no-regression matrix (§9/§10 re-run).** The phase-2 exactly-once
drill unchanged: latency ledger (pure vs mutating medians — expect the
~9-11 ms premium, no F3 regression), partition-mid-effect →
reconcile-on-restore → cross-carrier byte-identical dedup replay (md5 +
mtime + audit chain 1 allowed/1 settled/1 replayed).

**E6 — revoke + replay-before-listen (write-path live).** §10 R4 re-run
(revoke mid-dormancy → tombstone lands, re-export withdrawn,
reachable-but-refused, refusal survives origin restart) + the restart
barrier: with a credential carrying the tombstone, restart the origin daemon
and assert (log order) the tombstone replay completes before the WAN
listener binds.

Teardown per §8 + re-close 7841; revert any worker idle-timeout override to
the committed 10-minute build.

### §12 results (2026-07-13 campaign, direct WAN path, acct-e-drill)

- **E1 PASS** — serving store deleted mid-unsettled-effect: origin classified
  the outstanding row `ambiguous` (never `not_sent`), gate reopened after
  reconcile, next mutation settled. The pre-F3 false-`not_sent` hole is closed
  on the real wire.
- **E2 PASS** — same-epoch rollback restore tripped the sentinel:
  `FED_LEDGER_EPOCH_POISON` logged, durable `peer_epoch_poison` row survived an
  origin restart, gate held closed; a fresh-epoch store resumed traffic
  (poison keys the old epoch only).
- **E3 PASS** — 5s-deadline mutation with the serving module SIGSTOPped:
  origin got `fed_deadline` + effect id, row stayed unsettled, serving ran the
  dispatch to its own terminal and recorded the REAL outcome
  (`recorded|response`), reconcile served the truth.
- **E5 PASS** — pure p50 79.6 ms vs mutating p50 99.4 ms (~20 ms premium, no
  F3 regression); partition-mid-effect → ambiguous → heal → reconcile settled
  `recorded`; single execution proven by file marker + md5.
- **E6 PASS** — live revoke: durable tombstone, re-export withdrawn,
  `closed:tombstoned` health, refusal survived origin restart while the box
  stayed TCP-reachable.
- **E4 PASS** (run same-day after re-enrollment, acct-e4-drill, relay
  carrier, idle=4s flapping): 326 real 4000→dormant transitions over ~17 min
  with a 4 s-cadence mutating stream. Exactly-once held: 100 recorded
  send_log rows ↔ marker advanced exactly +100 (1:1), 2 honest `not_sent`
  (refused pre-wire during gate-closed windows, probe-visible as failures,
  never executed), ZERO stuck intent/sent rows, ZERO dedup duplicate rows,
  ZERO orphan/guard-leak/panic log lines, ZERO poison rows. The gate
  provably cycled (health sampled `gate_closed:true reason:dormant`
  mid-flap, `gate_closed:false` after recovery) and ended OPEN with the
  session established — no wedge after 326 close→fence→reconcile→reopen
  cycles. Stream-level failures (103) are the expected probe-timeout face
  of flapping (call lands in a dormant window), not effect losses: every
  fired effect is accounted recorded or not_sent.

Teardown note: delete drill iptables rules SPECIFICALLY (`iptables -D ...`);
never flush a chain on this box — `-F INPUT` removes ufw's own ACCEPT rules
under an INPUT DROP policy and locks out SSH (recovery: cloud test server
reboot restores ufw's saved ruleset, no login needed).


## Fed-cloud A4 signing key provisioning (2026-07-24)

`FED_CLOUD_SIGNING_KEY_HEX` is provisioned on BOTH rendezvous workers
(prod `subc-rendezvous` @ rdv.cortexkit.io and dev `subc-rendezvous-dev`),
closing the gap where `GET /v1/device/record` (A4 device-record mint,
key id `fed-cloud-v1`) would 503 `fed_cloud_key_unavailable` and the
deploy preflight would refuse the next deploy.

- The secret is the 32-byte Ed25519 SEED (hex), one DISTINCT key per
  environment (a dev-signed A4 record must never verify against the
  prod pin). The seeds live only in Cloudflare secret storage — never
  in the repo, launch scripts, or on-disk rig state.
- Public keys (for client-side `FedCloudKeyPin` config when the org/A4
  client plane is wired):
  - prod  (`fed-cloud-v1`): `e5b00b1bc8f5e255fcce2e021b85b38279bb989ea3702dcd3677488e69e70111`
  - dev   (`fed-cloud-v1`): `318f9ee190cab47a5b9c70f49e1544cf7784006ec5bccccd3b7e6e892086cb30`
- Rotation: mint a new seed, `wrangler secret put FED_CLOUD_SIGNING_KEY_HEX`
  with `FED_CLOUD_SIGNING_KEY_ID` bumped (`fed-cloud-v2`), then update
  client pins; the verifier rejects any envelope whose `key_id` differs
  from the pinned id, so rotation is a coordinated pin cut.
- Deployed-code note: `wrangler secret put` re-deploys the WORKER'S
  CURRENTLY DEPLOYED bundle with the new secret; it does NOT push local
  code. The prod worker still runs the phase-3b-era bundle (no
  `/v1/device/record` route yet — 404 there today, 401-on-missing-auth on
  dev which has the newer route); the secret sits ready for the next
  real code deploy.


## Dev peer provisioning errata (2026-07-25, live pair-today bring-up)

Two version-drift traps in hand-authored dev profiles (both hit standing up
the prod computer for the phone companion; the e2e rigs author these correctly so
unit/integration coverage never surfaces them):

1. `bind_identity` is REQUIRED on every peer entry since fed-wire §8.4
   (r6): `{"session": "..."}`. `harness` is forbidden in the profile:
   callosum sets it from the roster's device class. Legacy `project_root` values
   are accepted but ignored; for now callosum supplies its own absolute store
   directory on every loopback route.
2. The `"verified": true` dev grant is ONE-SHOT and fail-loud: the first
   serve-mode load migrates it into the durable roster (Local(Verified))
   and rewrites the profile WITHOUT the field; re-adding it afterward is
   a hard load error ("no longer accepted"), not a re-migration. After
   migration the roster is the sole trust authority — later peers go
   through `add-peer` + pairing, or a fresh profile + store wipe on
   disposable rigs.


## The rendezvous worker lives in cortexkit-cloud (since 2026-10-08)

The `subc-rendezvous` Cloudflare Worker (rdv.cortexkit.io) moved, with its
history, to the private cortexkit-cloud repository, which CLOUD owns. Its code,
tests, deploys and post-deploy smoke checks live there; send any change to the
worker to CLOUD. This repository keeps the wire contracts the worker
implements (`docs/rdv-wire.md`, `docs/push-wire.md`) and their vectors
(`test-vectors/rdv-wire`, `test-vectors/push-submit`). cortexkit-cloud pins
copies of those and byte-compares them against this repository's first-parent
master in CI, so a vector change lands here first and CLOUD then moves its pin.

### device_epoch 0 on pre-2026-07-25 devices (expected, not an anomaly)

The A4 device-record layer — the `device_epoch` column, the increment on
re-enrollment/rotation, and the `GET /v1/device/record` route — all
landed together in `82f9310` (2026-07-18). The prod worker ran a
2026-07-16 bundle until the 2026-07-25 redeploy, so any device enrolled
or rotated before that date did so on a worker with no epoch column at
all. The migration adds it with `DEFAULT '0'`, so those rows read 0 and
their signed A4 records honestly report 0.

This is not a supersession gap: `/v1/device/record` returned 404 before
the redeploy (verified in the deploy smoke), so no A4 record could have
been minted pre-redeploy, and there is no stale signed record that a
non-advanced epoch would fail to dominate.

It self-heals: the next live-key rotation re-enroll or `rotate-token`
reads the durable value and writes prior+1 (0 → 1), and it cannot
compound because the increment is read-then-write against the row rather
than derived from `token_version`. Rotating purely to make the number
look right is unnecessary.

Read `device_epoch` as "re-enrollments observed by epoch-aware code",
never as a retroactive lifetime count.

## Verifying the audit chain (2026-08-12)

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

`scripts/verify-audit-chain.py` verifies the `fed_audit` hash chain in a live
store, checking TWO independent properties and reporting them separately:

- **payload integrity** — each row's hash is RECOMPUTED from its contents and
  compared against the stored `row_hash`, per `hash_version` (v1, v2 and v3 have
  different preimages; v2 and v3 both exist in live data today).
- **link continuity** — each row's `prev_hash` matches the previous row's stored
  `row_hash`, plus the checkpoint seam after a prune.

It is a SECOND implementation, written from the schema, deliberately not sharing
code with the daemon's own `verify_audit_chain`: a verifier that shares the
writer's bug agrees with itself, and one implementation agreeing with itself is
not evidence. Independence means implementing the same SPEC separately — NOT
skipping the check, which is the trap this script fell into for its first three
weeks (see below).

    python3 scripts/verify-audit-chain.py              # deployed daemon's store
    python3 scripts/verify-audit-chain.py /path/to/store.db

Exit codes: `0` chain intact, `1` a problem was found (payload mismatch, link
break, seam break, or an unsupported `hash_version`), `2` REFUSED — the script
could not prove it is able to detect a break, so it makes no claim either way.

A full run over ~400k rows takes about 6 seconds, of which ~1s is the digest
recomputation. It is deliberately fast enough that there is no reason to skip it.

**Why it checks payloads, stated because the earlier version did not.** Link
continuity alone proves only that the chain is self-consistent. Alter a row's
`decision` or `outcome` while leaving `row_hash` untouched and every link still
matches — a tamper-evident log whose verifier does not detect tampering. That was
the real behaviour until 2026-08-16, and the first production prune was certified
with it, so that certification established link continuity and nothing more.
The self-test could not have caught it: it mutated `prev_hash`, the LINK field.
A CONTROL SHAPED TO THE CHECK YOU IMPLEMENTED CANNOT REVEAL THE CHECK YOU SKIPPED.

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

Reading a copied store requires all sidecars (`-wal`, `-shm`) — see the WAL
warning in Drill E2. The script opens `mode=ro`, which fails loudly on an
incomplete copy instead of silently reporting a truncated row count.

A copy made with `.backup` lands in WAL mode WITHOUT sidecars, so `mode=ro`
refuses it. Run `PRAGMA journal_mode=DELETE;` on the COPY (never the live store)
before verifying it.

## More than one .lease file in the store directory

The store lease is keyed on MODULE IDENTITY, not on the database file path:
`fnv1a_hex(module_id \x1f backend \x1f scope_key)` names the file. So a module
rename leaves the OLD identity's lease behind, and both files sit in one
directory against one database. On the deployed computer today:

    7c73b5ee23670d04.lease   module_id "callosum"          <- live
    fdf596b6493749bf.lease   module_id "subc-federation"   <- orphan, 2026-08-06 rename

**Do not delete the orphan.** It is inert (nothing holds it) and removing it
fixes nothing — the hazard is the identity-derived key, not the leftover file.

**The hazard it demonstrates**, which matters for offline ceremonies: a tool
invoked with the WRONG OR OLD module id acquires a DIFFERENT lease and believes
it holds exclusivity, while the running daemon holds its own lease on the SAME
store.db. Two writers, each correctly convinced it is alone, contending on
different names for one file. This is why the offline-ceremony procedure requires
the daemon STOPPED and requires tools to derive coordinates from config rather
than from operator input — see `.cortexkit/internal-docs/designs/f13-offline-authority-ceremonies.md`.

If you see more than one, identify the live one by module id rather than by
timestamp (a rename can leave the orphan newer than the survivor if the old
identity ran more recently):

    python3 -c 'h=0xcbf29ce484222325
for b in ("callosum\x1fsqlite\x1fdefault").encode():
    h^=b; h=(h*0x100000001b3)&0xFFFFFFFFFFFFFFFF
print(f"{h:016x}.lease")'

## Re-keying a paired local peer (2026-07-25)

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

There used to be a `roster_cli_commit_verified` in `store.rs` — a bare upsert to
`local_verified` with no ceremony, no callers, and a name that reads like the
sanctioned path. It has been deleted rather than documented, because the next
person searching for "the API for this" would have found it and had no way to
know it skipped the window check.

### Related surfaces that are not bugs

- `ck callosum devices --store` lists re-enrolled-pending peers (the T1
  re-pair-required set), not all local peers. A locally-verified peer is
  deliberately absent.
- The stale roster row for the old key can be left in place temporarily. Use
  `ck callosum roster retire` after the key is absent from the profile when the
  standing local trust grant should be removed.
- The verify code is derived from both keys, so it changes when the peer re-keys.
  A cached code from the previous identity will not match.

## Restoring trust from a backup (2026-09-06)

The store is one file per machine that holds two kinds of state with opposite
restore rules: the TRUST axis (roster, supersession watermarks, tombstone
history, per-org authority, and the peer-memory tables) is human-confirmed and
unrebuildable from the cloud, so it restores; the exactly-once ledger, the
audit chain, the counters, and the store identity must NEVER restore, because
a stale copy presents past mutations as unexecuted under an incarnation peers
already hold ledger rows for, and a restored audit tip lets new rows chain
from it with a silent gap. Whole-file placement of a backup is therefore a
refusal, not a procedure. Design: `.cortexkit/internal-docs/designs/b1-trust-only-restore.md`.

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
device key SURVIVED is a different case (origin store loss under a live key,
design T4); re-enroll rather than import there.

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

## Vendored cross-repo vectors: drift check (2026-08-06)

The scan is executable: `python3 test-vectors/scan-vendored-ids.py` (`--verbose`
for per-file counts), and CI runs it. The prose below is the reasoning behind
each of its refusals, not a separate manual procedure -- a checklist re-derived
by hand loses its coverage assertions first, which is the failure this check
exists to catch.

Fed vendors test vectors minted by other repositories, because a fixture written
here encodes what THIS repository believes a producer emits and therefore agrees
with its own misunderstanding. Vectors minted by the producer disagree out loud.

Current vendored corpora and their sources are recorded INSIDE each file, under a
`source` key naming repo, commit, path and family. That is what makes this check
mechanical rather than archaeological.

### The gap this check exists to cover

`every_vendored_case_has_a_consumer` (in the consuming test) asserts that every
case IN THE VENDORED FILE is executed. It reads the local snapshot and cannot
see the producing repository, so it catches exactly one direction:

| failure | caught? |
|---|---|
| a vendored case has no consumer here | YES, the suite goes red |
| the producer ADDS a case and we never re-vendor | NO, the suite stays green forever |

The second direction has no automatic mechanism. A CI check would need the
sibling repository, which is not present in fed's CI — and a cross-repo test that
silently SKIPS in CI is worse than no test, because it reports coverage it does
not have. So this is a procedure step rather than a gate, and it is written down
because that is the only thing keeping it real.

### Enumerate OUR files, never the list we were handed

A producer announcing a re-mint scopes the notice by what it believes we took,
and it cannot know that. A request naming two corpora arrived once while this
repository held a third, vendored months earlier from the same fixtures and
forgotten; it carried the retired identifiers the re-mint existed to remove.

So the first step is always `find test-vectors -type f` and check every file
carrying a `source` key, INCLUDING any the notice did not name.

### Scan by DECODING, never by grepping

A fixture's values may sit base64url-encoded inside signed tokens, where a text
search cannot reach them. A plaintext scan over such a corpus reports on the
population it could see with the confidence of one that saw everything: run
against two corpora carrying 13 affected tokens, a text search found 2 strings
and called one of the files clean.

Decode every JWS payload — split on `.`, base64url-decode the middle segment,
parse it as JSON — and search the decoded claims.

AND NAME SOMETHING THE SCAN MUST FIND BEFORE TRUSTING A ZERO. A decoder that
silently matches nothing reports exactly what a clean corpus reports. Either
count the tokens that carry the EXPECTED live values (a nonzero count turns the
zero into a measurement) or run a synthetic token containing the value being
hunted and assert the scanner sees it.

TWO ASSERTIONS, NOT ONE. "Found something" catches a decoder that matches
nothing; it does NOT catch one that matches SOME. A walker that skips a subset
-- because a token's shape or header falls outside what it recognises -- still
satisfies a found-something control on the tokens it did visit, and a corpus
passing because the offending token was never VISITED is indistinguishable from
a clean one. So also assert the walker reached EVERY carrier: count carriers
independently straight off the raw bytes and require the two counts to agree.

THE TWO COUNTS MUST NOT SHARE A DISCOVERY MECHANISM. If both derive from the
same pattern, anything that pattern misses is invisible to both: two numbers
that move together and agree while both are wrong, which is a duplicate wearing
the costume of a cross-check. Take the first count from the token-shaped walk
and the second from an unanchored sweep of every base64-looking segment,
regardless of token shape.

That pairing is load-bearing rather than belt-and-braces. The walk cannot see an
UNSIGNED token (`alg: none`), whose signature segment is empty and so fails a
three-non-empty-segment pattern; a retired identifier inside one is invisible to
both the walk and a plaintext grep. Measured here: for such a token the walk
reports 0 and the segment sweep reports 1. The sweep covers exactly the walk's
blind spot, which is the property that makes the second number informative
rather than confirmatory.

No unsigned token exists in these corpora -- verified by decoding every base64
segment sitting outside a matched token and finding none that parse as JSON --
and a producer emitting one into a signed-vector corpus would be a contract
violation in its own right. The limit is recorded rather than patched: a fix
aimed at a shape nothing emits adds a code path nothing exercises.

A trap worth stating, because it cost a run here: a hand-built control token
must have REALISTIC segment lengths. A minimal one whose header and signature
segments are a few characters long will not match a token-shaped pattern, and
the control then fails for its own reasons while looking like a scanner defect.
THE CONTROL IS ONLY WORTH HAVING IF A FAILING CONTROL IS DIAGNOSABLE: one that
can fail for reasons unrelated to what it measures is not a weaker control, it
is a second thing that can mislead, sitting in the position of maximum trust.

### Run before any release, and after any peer reports a corpus change

One shape rule for any allowlist this check consults: REFUSE WHEN THE ALLOWLIST
IS EMPTY rather than evaluating against it. An empty allowlist fails every
identifier at once -- maximum noise at the moment of least information -- and the
natural response to a wall of failures is to distrust the check and disable it,
not to debug the source it read. A check whose failure mode is "everything is
wrong" gets turned off.

For each vendored file under `test-vectors/` that carries a `source` key:

0. Verify the commit you were given is a FULL 40-character hash before using it.
   A truncated hash that remains a unique prefix resolves silently to the right
   commit, so the instrument degrades without any signal; git refuses a
   malformed full-length hash outright, which is the loud failure worth keeping.
1. Read the `source` block: repo, commit, path, family.
2. In the sibling repository, compare that family at its current HEAD against the
   vendored copy.
3. A difference is REAL PRODUCER DRIFT, not noise — producer corpora are minted
   deterministically (fixed `iat`, deterministic `jti`) precisely so that a diff
   after regeneration means something changed.
4. If the family GREW, re-vendor and add a consumer for each new case. The
   consumer test will fail until every case has one, which is the direction that
   direction is fenced.
5. If a case CHANGED, treat it as a contract change and read what moved before
   updating — a changed expectation may mean the producer's rule changed, not
   that the fixture was corrected.

### Assertion rules for any new vendored consumer

- MIRROR THE PRODUCTION CHAIN, not a convenient entry point into it. Trace the
  real consumer and enumerate every stage it runs; assert WHICH stage refused,
  not merely that something did. A vector executed against the wrong stage
  carries the authority of a cross-repo contract while measuring something else,
  which is worse than a vector nobody runs.
- ASSERT REFUSAL WHOLE, not non-acceptance. A truncating implementation also
  stops short of applying an over-limit set, so a non-acceptance assertion
  cannot separate the two — and truncation is the worse failure, because the
  caller holds a silently narrowed set it believes is complete.
- ORDER THE ACCEPT CASE FIRST. Every refusal is satisfied by an implementation
  that refuses everything, which on an authority path is an outage, not a fence.
- SIGNED families: verify at the corpus's own `verification_times`, never wall
  clock, and assert the signature VERIFIES as a precondition of any negative —
  otherwise a key mismatch masquerades as the refusal under test. Pure-data
  families must NOT pin a clock.

## Local prefrontal integration

The daemon catalog must register the module as `prefrontal`. Callosum sends
agent inbox notices and flow display lookups to that module ID. The local push
and remote-provider operations require the daemon-stamped
`reserved:prefrontal` caller; a request body cannot supply this identity. See
[the local caller policy](push-wire.md#local-management-caller-policy).

## Landing and deploying

Run `scripts/quick-check.sh [base]` (default `origin/master`) for changed-crate
tests, fmt, workspace clippy and cheap scans **on the Linux build server**. The
operator's computer only submits gates and deploys; it does not build or test for normal gating.
Quick check snapshots working-tree changes and resolves the base commit before
submission, so selection does not depend on remote refs in the job's snapshot;
session, call-path, store/schema and rig changes also run the daemon e2e suites
before deployment. The protected paths are listed in `scripts/lib/quick_check.py`.

Commit and fast-forward local `master`, then run `scripts/deploy-local.sh` from
that clean branch. **`scripts/deploy-local.sh` still builds the release binary on
the local computer**, then signs and deploys it. It is macOS-only (it signs with
`codesign`); on Linux and Windows there is no deploy script yet. An unpushed master is allowed with a warning.
Watch
`ck module status callosum` and `ck --json provenance callosum`, exercise the
phone call path, and fix forward if needed. Signing, debugger refusal, health
wait and schema-aware automatic rollback still apply; never downgrade a store
whose schema exceeds the backup binary's support.

After observing the deploy, run `scripts/remote-gate.sh HEAD` for the exact-commit
Linux full gate and `scripts/e2e-remote.sh` for the daemon end-to-end suites,
then push. For full working-tree gates, `scripts/local-gates.sh [--e2e]` also
submits itself to the Linux build server despite its historical name. `--e2e`
and the quick-check e2e lane run `scripts/e2e-gates.sh` directly inside that same
job, without submitting a nested job. `remote-gate.sh` marks its exact-commit job
the same way. `CALLOSUM_IN_JOB=1` is the explicit internal marker, not an OS or
hostname heuristic; do not set it on the submitting machine.

All three submission wrappers share `scripts/lib/motor_submit.sh`. It resolves
`subconscious` next to the repository (`../subconscious` from the repository root)
(also for linked worktrees), snapshots it with `ck motor run --sibling`, and
sets `SUBCONSCIOUS_ROOT` and `CALLOSUM_SUBC_TARGET_DIR=$PWD/target/subc` in the job.
The sibling snapshot is read-only, so the daemon must build in the job's own
writable target directory. Set `SUBCONSCIOUS_ROOT` to override sibling discovery.
The wrapper saves its reattach secret in a private temporary directory and
streams all suite logs. If `ck motor run` returns 200 (the build server refused
the job before it started, so nothing ran), it submits again up to 12 times,
15 seconds apart (3 minutes of waiting); a job that ran and failed is never
submitted again. If it
returns 201 (connection lost), the wrapper reattaches to the same job, up to 8
times with growing waits, and then reports the job id to reattach by hand. It
returns the suites' exit code and never falls back to a local build.
`scripts/remote-gate.sh` uses the same refusal retry and reattach. Its clean
commit checkout defaults to `~/Work/Projects/CortexKit-scratch/callosum-remote-gate`;
set `CALLOSUM_GATE_DIR` to put it elsewhere. It must sit outside the
repository: the build server refuses nested workspaces, and the script refuses
a gate path inside the repository for that reason.
`scripts/e2e-gates.sh` is the standalone Linux daemon-rig job entrypoint.
Full gates retain every test and scan
check, print per-stage timings/log paths, and fail if any stage fails. GitHub CI
is paused for private-repository billing; when restored, keep the Windows
workflow in the post-deploy loop too.

Linux never compiles `#[cfg(target_os = "macos")]` code. When changing those
paths, explicitly opt into a native check with
`CALLOSUM_LOCAL=1 scripts/quick-check.sh [base]` or
`CALLOSUM_LOCAL=1 scripts/local-gates.sh`. The script prints a local-run warning;
this is an exceptional macOS-only check, not the normal gating path. Even in
this opt-in mode, selected daemon e2e suites still use `scripts/e2e-remote.sh`.

## Native Windows CI

`ci.yml` runs `Test (windows)` on `windows-2025` for the same triggers as
`Test (ubuntu)`, including pushes to `train/**` and `master`. It runs
`cargo clippy --locked --workspace --all-targets -- -D warnings` and
`cargo test --locked --workspace` using native Windows Rust, not WSL or a
cross-compiler. Both test jobs have a 180-minute timeout and a SHA-pinned Cargo
cache keyed by runner OS, lockfile and compiler version.

The Windows job is unconditional. `scripts/train-push.sh` delegates the landing
verdict to `scripts/watch-ci.sh`, which checks the entire `ci.yml` run rather
than an allowlist of Linux jobs: a Windows failure blocks landing too. Both
scripts are lifted unchanged from AFT and watch `tests.yml` by default, so in
this repository run them with `WATCH_CI_WORKFLOW=ci.yml`; without it they watch
a workflow callosum does not have. The train
precondition checker enforces the Windows cache rules as well as the shared
trigger, condition, concurrency and timeout rules.

The normal test command does not run `#[ignore]` daemon-rig suites. Those need a
sibling `ck-subc` build and POSIX process-group teardown; continue to run the
rigs on the Linux build server with `scripts/local-gates.sh --e2e`. Native Windows
CI is runtime evidence for the non-ignored suite, not a Windows daemon installation,
router discovery or WAN-probe test.

Windows directory synchronization currently has an explicit interim no-op
policy: file bytes are synced before publication and NTFS rename is atomic,
but a freshly created directory entry may be lost after an immediate power
cut. Unix directory sync and error handling remain unchanged.
`windows_directory_sync_returns_ok_without_opening_parent` in
`crates/fed-core/src/identity.rs` pins the no-op on every platform. The
retirement journal retains the Windows read access needed for locking without
changing append placement. Pairing confirmation reads through that
same locked handle because Windows byte-range locks deny reads from a second
handle. This interim policy should be replaced by a shared helper, planned in
the cortexkit commons crates, that replaces a file durably on every platform,
including making the directory entry survive a power cut on Windows. See
cross-platform census findings 7, 8 and 12.

`.gitattributes` preserves committed fixture bytes instead of relying on a
CI-only Git configuration. Every Rust source retains LF line endings so
structural scanners match exact source lines. Both test jobs print
`git ls-files --eol` for the pinned files and check
that fixture checkout bytes match the index.

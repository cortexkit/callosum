# Callosum operator runbook

This runbook is for a person who runs callosum on their own computers. It
covers installing the binary, creating device identities, pairing phones and
computers, configuring the subc daemon, checking health, and backing up or
restoring trust. Protocol details are in [fed-wire.md](fed-wire.md),
[rdv-wire.md](rdv-wire.md) and [push-wire.md](push-wire.md).

## 1. Binaries

Every computer needs the subc daemon (`ck-subc`, from the CortexKit
subconscious project) and callosum (`ck-callosum`). A computer that serves
calls also needs the modules it exposes.

Install callosum with `ck setup`, which takes it from a release archive, or build
it from source:

```sh
cargo build --release -p fed-module --bin ck-callosum
```

The subc wire crates and the shared CortexKit crates (`cortexkit-store`,
`cortexkit-store-types`, `cortexkit-log`) come from crates.io.

One binary has two roles, chosen by its arguments. The subc daemon supervises
it with `--subc` (serve mode). Any other invocation is the operator CLI. Place
it in the CortexKit bin directory, `~/.local/share/cortexkit/bin/ck-callosum`.
On macOS a release archive holds the app `Connected Devices.app` with the program
inside, because macOS asks for permissions under an app's name. `ck setup` and
`ck upgrade` put the app into `~/.local/share/cortexkit/apps/callosum/` and a link
to its program into the bin directory. Don't copy the program out of the app: its
signature covers the whole app, and macOS ends a copy at once.
The umbrella `ck` command finds it there, and the `program` path in
`subc.jsonc` (§4) points there.

On macOS, the binary must be signed with hardened runtime. Hardened runtime
stops another process of the same user from attaching a debugger and reading
the launch nonce out of callosum's memory. Release archives are signed this
way. If you sign a build yourself, pass `--options runtime` to `codesign`: a
plain `codesign --force --sign -` silently removes hardened runtime.

Run the operator CLI as `ck callosum <command>`. The umbrella `ck` runs
`ck-callosum <command>`, so you can also call `ck-callosum <command>` directly,
for example when `ck` is not installed.

- `ck callosum --help` (also `-h` or `help`) lists the commands.
- `ck callosum --version` (also `-V`) prints one line,
  `ck-callosum <crate version> (<first 12 hex digits of the build commit>)`,
  and exits 0. It opens no store, reads no configuration and touches no
  network or daemon, so it is the way to confirm which build a copied binary
  is.

## 2. Device identities

Each computer has one protected identity. The running daemon creates it
directly in the claustrum vault, and it is never copied between computers.
There is no command that generates or upgrades a key.

1. Configure claustrum with module-secret support (the API used by
   `cortexkit-claustrum-client` 0.13.0) and managed callosum storage as in §4.
2. Callosum accepts direct incoming connections on every network, on port
   7841, by default. To use another address, set the listen address in desktop
   Settings (`/network/listen_address`). Set it empty to dial out only. The
   port is reserved at startup, but connections are accepted only once a device
   is paired or a QR pairing code is open. If port 7841 is taken, for example by
   the callosum of another account on the same computer, it takes the next free
   one up to 7850. It has no such alternatives for another port that you set. If
   it can't open a port, callosum still starts, uses the relay only, and its
   health names the address.
3. Start callosum under the subc daemon. After registration, callosum connects
   to the vault through its own daemon connection, so the vault knows the
   caller is callosum. A connection that cannot prove this sees no module
   secrets. While the vault is unreachable, startup waits and only health is
   served until the identity has loaded. On a first start, with no identity in
   the vault and none recorded in the store, callosum creates a protected
   identity. A store that already records a public identity never gets a
   replacement, because existing pairings would break. If the vault doesn't hold
   that identity, health says so and callosum waits: restore the Credential Vault
   data that holds it, and the start goes on without a restart.
4. Print the recorded fingerprint, then exchange public keys and add peers as
   in §3:

```sh
ck callosum fingerprint
# For a non-default managed store:
ck callosum fingerprint --store /path/to/callosum/store.db
```

`fingerprint` takes no key or profile path; a path argument is refused without
opening it. The daemon must have recorded the public identity first.

Callosum keeps its secrets only in the vault. An ordinary callosum update cannot
replace the protected identity item; only the operator can delete it. After a
crash or a lost reply to a write, callosum recovers by reading and comparing,
never by writing again blindly.

| Module-secret item | What it holds |
|---|---|
| `identity` (protected) | Versioned X25519 private key and Ed25519 seed |
| `device-token` | The account's device token, bound to the account signing pin |
| `push-seal.current` | The active key for opening push notifications |
| `push-seal.<first-52-public-hex>` | A staged or previous key of that kind |
| `pending-enrollment` | A saved request to join an account |
| `enroll-transition` | A join that is being installed |

All items are private to callosum's attested module space. Plain pins and
revocation history stay in the managed store. Credential Vault must support
module secrets. With an older vault, Connected Devices serves only its failing
health report. Update Credential Vault and restart Connected Devices.

## 3. Paired devices and permission groups

`ck callosum` validates device and permission-group edits before committing them
to the managed store.

Enrollment start, resume and withdrawal require HTTPS. For isolated test
services, see the [developer startup flags](development.md#local-module-settings).

**Start the daemon before using `fingerprint` or `add-peer`.** The daemon
provisions its identity in the vault and records the
X25519 and public Ed25519 identity halves in its store. If the vault's identity
differs from the recorded halves, startup stops instead of replacing either.

`add-peer` records an unverified key without giving it any access. It refuses
this computer's own key and keys that are already verified. For store reads
and commands such as `add-peer` and `roster retire`, pass `--store` where
supported, or set `FED_STORE_PATH` to the daemon's managed `store.db`. The CLI
does not create or migrate the store.

QR pairing and attestation, `roster set-class`, `peer set-profile`,
`remote-pair set-profile` (also with `--clear`), and `expose add` and
`expose remove` use the running local daemon's store. They no longer accept
`--store`: remove it from old scripts and use the daemon that
owns the store you mean to edit. Where an edit needs approval, verify it's you
when the daemon asks: Touch ID or password on macOS, Windows Hello on Windows,
and polkit on Linux.

On Linux, run `ck setup operator-prompt` once so that the CortexKit service can
ask. At the computer's own screen, the question opens in a window. Over SSH, and
on a server without a screen, polkit asks for the account's password in the
terminal of the `ck callosum` command that needs the approval. Nothing shows
while you type it. The account needs a password for this, even if you sign in
with an SSH key, and the command needs a terminal of its own: a script or a
scheduled job can't be asked. If you ran the setup with an older version, run it
again; its rule only allowed an answer at the computer's own screen.

`pair --qr`, `pair --computer` and `remote-pair add` read
`server.describe.operator_prompt` before they show a code. If the CortexKit
service says that it can't ask, they print its message, which names what to do.
They then end without opening a window: `pair --qr` with exit status 1, the
other two with 2. They go on if a paired phone, or Alfonso on another computer,
has an approval key and answers questions from other computers, because it can
approve instead. They also go on if that can't be read, or if the service
doesn't say.

The CortexKit service accepts a typed `yes` only where it reports that the
operating system has no prompt at all (`unsupported_platform`), which it doesn't
on Linux. A refused edit names the reason in `detail.reason`
(`docs/push-wire.md`, "Why a confirmation is missing").

Sharing (`share-v1`) currently refuses peers with `OrgGrant` roster provenance
or a required organization transport gate. The share hello is refused with
`bye fed_share_unavailable`, and a call is refused at authorization with
`fed_not_exposed`. Organization transport admission for share sessions is not
implemented yet.

### Pair two computers

```sh
ck callosum pair --computer <name or fingerprint> [--allow | --no-allow]
```

This command works through the local subc daemon, which must have synced the
account's device list (enroll first, §3 "Enrolling a computer in the account").
The name or fingerprint must identify exactly one available computer in that
list; an ambiguous name lists the matches with fingerprint and platform. The
command first asks whether the other computer may also add phones, Alfonso and
other computers to this one. `--allow` and `--no-allow` answer this in advance. An
unclear answer is asked again, and a closed input counts as a no. The question comes
first because the pairing expires two minutes after the code is shown.

The command then opens a pairing window for that computer and waits for the other
computer to take part. It shows a comparison code and asks `Do they match? [y/n]:`.
Answer `y` only if the code matches the one on the other computer. The command sends
both answers in one request, and the daemon asks once, naming everything that a yes
allows.

After a yes to both, the first desktop app that the other computer adds within ten
minutes starts without the vault hold. The log line `added a desktop app without a
vault hold` and the audit row of the grant (`"vault_hold":
"none_first_app_allowed_by_pairing"`) record it. If an app has the hold although it
should not, Callosum was probably restarted after the pairing, the ten minutes had
passed, or it wasn't the first app: run `ck callosum vault-hold clear <device>` on
this computer.

At the safety level Locked, the daemon refuses to ask in a terminal. The command
then says so after the codes were compared. If no paired phone or app could confirm
instead, it also says to choose another level with `ck safety`, pair, and go back to
Locked. If the CortexKit service protects its settings with approvals (`ck safety`
says whether it does), leaving Locked can itself need the desktop app or a trusted
phone.

After a successful pairing, the new computer can use nothing
here until a sharing switch is on (see "Enable a sharing switch").

### Unpair a device

```sh
ck callosum unpair <name or fingerprint> [--yes] [--json]
```

This works through the local subc daemon for a paired computer, phone,
simulator or desktop app, without the desktop app. It shows the device and
asks you to type `yes`; it does not ask you to verify it's you. `--yes`
skips the question and is required without a terminal. `--json` prints
`{"fingerprint","name","added_devices"}` and still asks unless `--yes` is also
given. `added_devices` lists the phones and desktop apps that an unpaired computer
had added here, each with `name`, `kind` and `fingerprint`. They stay paired, and
the command names them before it asks, or with `--yes` on standard error.
Unpairing ends only this computer's side: the device stays in your account,
so on another computer run `ck callosum unpair` for this one too, or pair
them again. Use `ck callosum roster retire` (see "Retire the old key after
re-keying") only for a key that is no longer configured here.

### Pair a phone with a QR code

```sh
ck callosum pair --qr --class <phone|sim|app> [--group <group>]
```

The command needs a terminal. It prints a QR code that expires after five
minutes. Scan it on the device, or copy the `ckpair:` text and use **Paste** on
the device (including on a simulator without a camera). When the device
connects, type the four words it shows and approve the pairing with the daemon.
A blank answer declines. If the daemon can't ask or the question is declined, the
command prints why and asks for the words again. The window stays pending until
two minutes after the scan, so no second scan is needed. Without a group, a phone or app can use the operations
that modules declare for it, and a simulator can use none. `--group` names an
existing permission group, which adds to them.

A device that is paired already can be paired again, for example if the phone
never got the result of the first pairing. The command prints
`<name> is already paired here. Pairing it again starts afresh: …` before it asks
for the words. The new pairing replaces the old one and ends its open session. The
device's group, shares, choices and approval key of before are gone, as after an
unpair. If the words were right and nothing was paired, the command says
`The words were right, but …` with the reason.

QR pairing needs an enrolled account. The device connects directly if it can reach
an address in the code, and otherwise over a relay pipe of the account, for which
both must be online there. The command shows a code if the computer has a LAN IPv4
address that accepts connections or is connected to the account service, and
refuses if it has neither. The log line `a device claimed a QR pairing window` and
the audit row say `relay` instead of an address for a device that came over the
account.

`ck callosum pair --qr --attest <fingerprint>` takes the full fingerprint of an
already paired, verified phone and cannot be combined with `--class` or
`--group`. It records that the phone runs a verified release of Alfonso:
after the scan or paste, enter the four words and approve
`Count "<phone>" (key <short key>) as running a verified release of Alfonso?`
through the daemon. Nothing else about the phone changes.

### Pair a phone or app with another computer

Use remote pairing when the computer that will receive the new device (the
**target**) is not the computer where you can compare codes (the **confirming
computer**). The two computers must already be paired and running their
daemons. On the target, configure the initial group for each class you intend
to allow: `ck callosum remote-pair set-profile --class phone --profile <group>`
(use `app` for desktop apps). The group must already exist.

1. On the **target**, allow the confirming computer to confirm new devices:
   `ck callosum remote-pair allow <computer> --classes phone,app`. Use just
   `phone` or `app` to allow one class. The list replaces the previous setting;
   `--add-classes` adds to it.
   `ck callosum remote-pair allow <computer> --off` turns off both classes
   without unpairing any devices.
2. On the **confirming computer**, run `ck callosum remote-pair devices` to
   list eligible devices by name, platform, class and short fingerprint. Then
   run `ck callosum remote-pair add <target-computer> <device>`. Omit `--class`
   to use the listed class, or pass `--class phone` or `--class app`.
   Wait for the CLI to print `Ready`. Then, on the **phone or app**, start
   pairing with the target computer. If you start on the phone or app first,
   it fails because the target has not opened its pairing window yet; try
   again on the phone or app after `add` says `Ready`.
   Compare the six-digit code with the one on the phone or app, type `yes`
   only if they match, and verify it's you if the daemon asks.
   Wait for the CLI to report whether the pairing was granted. Ctrl-C asks
   the daemon to cancel the attempt.
3. Vault access stays on hold until you approve it on the **target**. When
   ready, run `ck callosum vault-hold clear <device>` there and verify it's you if
   the daemon asks. The first app after a pairing that allowed it needs no
   approval (see "Pair two computers").

Each name must identify one device. If a name is ambiguous, use the full
32-hex-digit fingerprint printed in the error. A short fingerprint is only a
display hint. These commands talk to the local daemon and do not edit the
store.

### Edit permission groups

Add an entry to a named permission group in the store, then assign that group
to the peer. The first entry creates the group if it does not exist:

```sh
ck callosum expose add \
  --profile stub-callers \
  --module stub \
  --tool stub_echo
ck callosum peer set-profile \
  --peer laptop --profile stub-callers
```

To expose a management operation, use `--operation <name>` (for example
`--operation usage.get`) instead of `--tool`. `expose remove` takes the same
flags. `expose add` and `expose remove` print `<peer> verified=<true|false>`
for every device that uses the group. Adding access for any verified device
asks for approval. Removing an entry or moving a device to a group that adds
no access does not. You can assign a group to an unverified device without
approval; that assignment grants nothing until pairing. `ck callosum expose
show` lists each device with its exposed tools and operations.

### See what a device can use

`expose show` lists only the hand-made permission lists. To see what one
paired device can actually use on this computer, including operations modules
declare for its class and Device Access switches, run:

```sh
ck callosum peer access <device>
```

Select the device by name, public key or fingerprint. The output groups one
line per operation by module, with each operation's reported state and whether
its access comes from a declaration, the hand-made list, or both. A short
count summary ends the listing. Use this to retire hand grants that
declarations now cover. Add `--json` to print the read reply unchanged.

Consumed services stay unexposable, with one exception: these `claustrum`
management operations, `secret.home`, `secret.phone_keys_register`,
`secret.deposit_keys`, `secret.deposit`, `secret.approve`, `secret.list`,
`secret.copies_check`, `secret.copies`, `secret.delete`, `secret.revoke_grant`, `manifest.approve`, `access.approve`,
`recovery.passkey_seal_phone`, `connect.describe`, `key.deposit`,
`connectors.list`, `manage.logout`, `manage.remove`, `manage.reactivate`,
`manage.set_plan`, `manage.set_charge_basis`, `manage.clear_condition`,
`manage.revoke_grant`, `manage.sync_resolve`, `manage.set_this_computer_only`,
`manage.secret_set_this_computer_only`, `manage.secret_edit` and
`push.secrets_read`. With them,
phones deposit sealed secrets and post signed approvals straight to the vault,
ask any vault which computer holds the secrets, list the names of the keys and
passwords to change after a lost computer was removed, approve a bot's GitHub App
gaining a repository, approve a module's request for access to a vault item,
seal the vault's recovery passkey file after the person approves its card, and,
during a package review, see which connections a computer already has and add
a key typed on the phone (add only: it never reads, replaces or deletes a key),
and, from the Sign-ins and keys page, list a computer's sign-ins and
keys and change one there. The vault refuses a phone's `manage.*` change unless
its route carries `build_class: production` (release-build proof); on a desktop
app the person verifies it's them for each change. Each operation must be
exposed explicitly for a phone; an app gets them through its Device Access
switches. Each call checks the current roster class: only `phone` and `app` may
invoke these operations, and `app` none of `connect.describe`, `key.deposit` and
`push.secrets_read`; `computer`, `sim` and an unknown class get none. Changing a
device's class removes this access on its next call after the roster cache
updates. Calls keep the caller identity `fed-phone:<fingerprint>` or
`fed-app:<fingerprint>`, not `callosum-self` (the identity of
callosum's own vault calls). Other vault operations and all vault tools stay
unexposable, and `share_operations` must not contain vault operations. The
exception is usable only with a vault version that accepts these phone
operations.

Callosum's routes carry no project. This includes peer call, watch and share
routes, and callosum's own vault and key-read routes. Callosum declares
`bind-no-project/v1` in its registration manifest. A legacy peer's
`bind_identity.project_root` value is ignored. Peers created by the CLI get only
the session `fed-peer-<name>`, with no project root. Profiles must not contain
`harness`. Callosum stamps the harness itself from the live roster and the
verified peer key: `fed-phone:<fingerprint>`, `fed-sim:<fingerprint>`,
`fed-app:<fingerprint>`, `fed-computer:<fingerprint>` or
`fed-unknown:<fingerprint>`. Only `fed-phone:` denotes a phone the operator
declared. An iOS Simulator device key is readable by other processes of the
same user, so a simulator carries no operator authority. A legacy row with no
class is stamped `fed-unknown:`.

### Seed a calling-only app profile

A paired desktop app needs no group: it can use every operation that modules
declare for apps. A group is only for operations that no module declares. The
first `ck callosum expose add --profile app --module <module> --operation
<operation>` creates it; pair with `--class app --group app` then. The class
comes from pairing, not from the group's name. The app calls the paired computer
and offers no modules of its own. Everything neither declared nor listed is denied. An
`app` peer's group must not contain any vault operation. Do not copy a phone's
group.

This example lists what an app uses for chats:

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

Watches count against the 24-subscription cap on Occipital's watch route (see
[concurrency-limits.md](concurrency-limits.md)). Changes, including sends,
Stop and commands, keep change-request semantics and use the exactly-once
ledger. This example covers only Occipital. Other modules' operations stay
denied until you add them explicitly.

### Enable a sharing switch

Pairing or re-pairing a computer turns on its `claustrum/vault` switch
automatically, with no separate operator confirmation. A store migration
(schema 67) turned it on once for computers that were already paired and
verified, including computers restored from a trust backup taken before that
migration. A later `off` survives restarts, trust restores and vault updates
until the next re-pair. Pairing a phone, sim, app or unknown-class device, and
later class edits, do not turn it on. While the switch is on, it follows every
operation the vault currently declares, including new watch operations, and
`needs_review` stays false. Other modules' switches still hold added operations
for review. The vault's own opt-out, `ck auth federation sharing off`, is
enforced by the vault itself.

To enable a named sharing switch for a paired computer, replace the example
fingerprint below with its full 32-hex-digit fingerprint from
`ck callosum devices list`:

```sh
ck callosum share 0123456789abcdef0123456789abcdef claustrum/vault on
```

Use `off` to disable the switch. A unique paired device name, such as
`ck callosum share "Test VM" claustrum/vault on`, is accepted as a convenience.
Names can repeat or change: an ambiguous name is refused without changing
sharing, and the error lists every match with its fingerprint. An exact
fingerprint always takes precedence over a name match. Prefixes are not
accepted. The operator confirmation for enabling a switch shows both the
display-safe peer name and its full fingerprint. Pairing enables only the vault
switch, and turning a switch off doesn't ask you to verify it's you.

### Manage which declared operations a phone can use

A paired phone that proves a release build on its current connection gains the
app operations declared by local modules without changing its permission group.
A simulator, an app, a computer, or a phone without that proof gets no
access from those declarations. Their configured profiles and sharing switches
keep working as before.

Only the computer (through the desktop app or `ck`), never the device the
switch limits, can change a declared-operation switch. In **Connected Devices**,
look for the phone's declared operations. Turn off an optional operation to
withdraw its automatic grant for that phone only. If the row also says it is
granted by the expose profile, the operation remains
reachable until you remove it from that profile. You cannot turn off a required
operation, but if you turned it off while it was optional, it stays off until
you turn it back on. Trust backups preserve off switches; unpairing or pairing
the phone again starts without the old switches. See the [declaration and switch wire
contract](push-wire.md#declared-operations-for-release-proven-phones) for how
these calls reach exactly the module process whose declaration granted them.

### Backfill a legacy peer's device class

Only a peer with no recorded class can be backfilled. Changing an existing
declaration requires re-pairing. A peer name resolves through the running
daemon's paired-device list; a fingerprint can identify a roster row without
a stored name.

```sh
ck callosum roster set-class <peer-name-or-fingerprint> phone
```

Check the name and class the daemon shows, then verify it's you to approve the
change. No daemon restart is needed. Use `app` instead of `phone` for
a calling-only app. Trust export and import keep the recorded class; a document
from an older release imports with no class. Only verified `computer` peers'
catalogs register `fed:<fingerprint>:*` providers. If a legacy computer still
has no class, backfill it to `computer` before relying on its re-exports.

### When changes take effect

Pairing, unpairing and permission-group changes don't require a restart. The
daemon wakes when it commits a change itself. Store changes made by a separate
CLI process take effect within about 10 seconds. The health report's `profile`
object indicates when the daemon could not apply the saved device policy.

Use the desktop Settings page for network, cloud, audit and connection limits.
It shows which changes apply immediately, to new connections only, or on the
next module start. See the [settings reference](module/callosum.md#settings).

### LAN mDNS discovery

A listening computer advertises `_cortexkit._tcp` on the local network by
default, but only while it has a paired device:

| What | Starts | Stops |
|---|---|---|
| Accepting direct connections | the first device is paired, or a QR pairing code is opened | when callosum exits |
| The mDNS announcement | the first device is paired | the last device is removed |
| Router port mapping (UPnP) | the first device is paired | the last device is removed |

So a computer with no paired device uses none of the three, and a dial to its
listen port is refused. When they start, macOS may ask whether "Connected
Devices" may find devices on local networks (incoming connections work without it), and
the Windows firewall may ask about incoming connections.

Turn off **Announce on the local network** in desktop Settings to
avoid announcing on a shared network. The daemon setting is:

```json
{ "network": { "announce_on_local_network": false } }
```

Cloud rendezvous and the other discovery paths are scoped to the account: they
reveal addresses only to devices enrolled in the same account, through a
service that authenticates the reader. mDNS is different. It is scoped to the
local network and unauthenticated, so every device on the segment can learn
that this computer takes part in a federation. The record contains the listener
details and a truncated transport-key fingerprint, never the raw key. Turn the
flag off when even that disclosure is inappropriate for the network.

### Enrolling a computer in the account

A computer joins the account's rendezvous registry with `ck callosum enroll`.
Enrollment needs a fresh human sign-in by the account holder. The rendezvous
service deliberately refuses machine-key tokens here: a stolen machine key must
not be enough to add a device to the account's dialable roster. Pass the
sign-in token in an owner-only file (`--account-file`), never on the command
line, where other local users could read it with `ps`. The running callosum
daemon owns the identity key and the device token, so start it before
enrolling. The CLI sends the sign-in token to that
local daemon, which never stores it.

For a private deployment, set **Service URL** and **Relay URL** in desktop
Settings, then restart Connected Devices before enrolling. The defaults use
the CortexKit cloud, so a normal install needs no edit. First enrollment creates the vault's
`device-token` item, not a new file. `enroll`, `login`, `withdraw`,
`devices remove` and `devices removal-cancel` all require the running daemon.
They accept neither `--key` nor `--credential`, and no positional path to the
daemon's device-token file. `--account-file` and `login --token-file` are
temporary request inputs, not daemon configuration.

For a local token or pin error that `login` can repair, `health.check` includes
`rendezvous_credential_error: "local_device_credential_invalid"` alongside the
rendezvous status. The field returns to `null` after the next successful local
credential check. It never exposes a token or file path. See
[rendezvous credential health](push-wire.md#rendezvous-credential-health-in-healthcheck)
for what desktop and terminal readers may rely on.

If a computer's saved request to join an account can't be read, for example after
going back to an older version, Connected Devices starts and paired devices keep
working. The account connection stays off, `rendezvous` is `unreachable`, and the
health summary says to run `ck callosum join cancel`. That deletes the saved
request and brings a sign-in that was there before back into use. The request may
still be waiting in the account, or may have been approved, so look at the device
list on another device.

`ck callosum join cancel` can't stop a join that was approved, because the
computer is in the account by then. It says so. Finish the join with `ck account
login`, or remove the computer on another device.

When the account enforces new-device approval, enrollment also needs the
sign-in context that the account service returns with that login
(`--signin-context-file`). The context is bound to that exact token and lasts
five minutes from the sign-in, so enroll within five minutes. Without it, or
after it expires, the challenge is refused with 403 `signin_context_required`;
sign in again. The new computer then waits for approval from one of your
existing devices. On a computer that is already enrolled,
`ck callosum devices list` shows pending requests, and
`ck callosum devices approve [join|removal] <id>` or
`ck callosum devices cancel [join|removal] <id>` acts on one.

```sh
# 1. Save a fresh sign-in to temporary, owner-only files.
# Add --no-browser on a headless computer; approve on any device.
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

The daemon keeps the device token in its own vault module space and replaces
it with `expected_version` on login and renewal. The CLI accepts no daemon
credential or identity-key path. After the next control connection, the log
shows `rendezvous lists this device's capabilities` with `capabilities=["fed-serve"]`. This is
what makes the computer appear in the phone's "Add a computer" list.

A pending enrollment shows its verification code at once and polls through the
daemon. If enrollment is interrupted, delete the temporary sign-in files as
above. `ck callosum enroll --resume` resumes the saved pending enrollment
without them, and `ck callosum withdraw` withdraws it through the daemon.
If the daemon stopped during a credential installation, it completes the
saved installation at startup and `enroll --resume` reports success.

`ck callosum login` repairs or imports a device token that was already issued;
it is not a human sign-in. It sends `--token-file <temporary-owner-only-file>`
with `--account-key-id` and `--account-key-pubkey` to the local daemon. The
daemon refuses a token for another device without replacing its credential.
Take the account key only from a computer of yours that is signed in, never from
a message or a website.
Delete that temporary input after a successful import. If the import fails, keep the
file owner-only for a retry until the daemon confirms storage: it may be the
only durable copy of the issued device token. Neither `login` nor `enroll`
accepts `--key`. Only daemon startup creates an identity.

### Choosing a message hub

`ck setup` and `ck upgrade` make a lone computer its own message hub without
asking. They do not promote a computer that already has a hub choice or a
computer pairing record, including a pairing still awaiting verification or
marked as removed. Paired phones, simulators and desktop apps do not receive
hub choices and do not prevent solo setup.

To choose a hub yourself, run `ck callosum hub set self`. If this computer is
already the hub, this does nothing and does not prompt. Otherwise, an existing
choice (including a cleared choice) or any computer pairing record requires
confirmation. Setting a hub by name or fingerprint, and clearing the hub
(`ck callosum hub clear`), also require confirmation. If a computer pairs, or a
different choice is recorded, while the first hub is being set, run the command
again to confirm; the unconfirmed request changes nothing. Use
`ck callosum hub show` to see the current choice and any conflict.

If two computers already run different hubs when they pair, Callosum switches
neither. This also applies when pairing the same computers again.
Pairing and sharing still work. After a pairing, `ck callosum pair --computer`
and Alfonso start `ck hub join --stream --yes-if-empty`, which joins this
computer to the other one if it has no Fonso, project or workspace. If both
computers have something, choose which hub to keep, then
run `ck hub join <name or fingerprint>` on the computer that must switch; it
shows a report before you confirm. That computer must already be paired with the chosen hub.
If the other hub isn't paired yet, `hub show` tells you to pair with it first,
using its account name when known or its fingerprint otherwise.
Moving an existing group's hub to the joining computer is a hub move: use
`ck hub move` to move the shared data, rather than treating pairing as a data
copy. If `hub show` says to pair with a computer, or to run
`ck hub move <this computer>`, this computer's group has its hub on one that isn't
paired here. That can happen when you first pair with one member of a group. Pair
with it next. The command is the other way: it makes this computer the hub.

## 4. Daemon config

Every computer runs callosum under the subc daemon, with managed storage and
the `fed:` prefix reservation. `ck setup` writes this entry. In `subc.jsonc`:

```jsonc
{
  "version": 1,
  // Required: callosum refuses to run without managed storage.
  "storage": { "backend": "sqlite" },
  "modules": {
    // The module id. Storage, the store lease and audit all key off it.
    "callosum": {
      // The CortexKit bin directory, the same binary `ck callosum` finds.
      "program": "~/.local/share/cortexkit/bin/ck-callosum",
      "reserved": true,
      "registration_channel": true,
      // No other module may register fed:* ids.
      "reserved_prefixes": ["fed:"]
    }
    // A serving computer also lists the modules it exposes.
  }
}
```

On the serving side, allow inbound TCP on callosum's port in the host firewall
(for example `ufw allow 7841/tcp`; if several accounts on the computer use
CortexKit, `ufw allow 7841:7850/tcp`). Callosum needs no other inbound port. The
dialing side needs no inbound rule.

### Start an isolated test daemon

Give a test daemon its own configuration, runtime and data directories, and
its own listening port, so it cannot conflict with an existing installation:

```sh
# XDG_CONFIG_HOME holds cortexkit/subc.jsonc.
# XDG_RUNTIME_DIR receives the connection file.
# XDG_DATA_HOME holds the managed SQLite stores; two daemons must never share it,
# because each store is guarded by a lease.
# SUBC_PORT=0 picks an ephemeral port.
XDG_CONFIG_HOME=/path/to/rig/config \
XDG_RUNTIME_DIR=/path/to/rig/runtime \
XDG_DATA_HOME=/path/to/rig/data \
SUBC_PORT=0 \
ck-subc
```

`SUBC_PORT=0` picks an ephemeral port and writes it into the connection file,
which is how clients find the daemon, so nothing needs the number in advance.
Pin a port only when a client outside the test setup must reconnect across
daemon restarts, and never pin the port of an installed daemon.

Callosum's own listener defaults to port 7841 on every network, which an
installed callosum may already hold. In the test daemon's
`config/cortexkit/callosum.jsonc`, set `/network/listen_address` to
`127.0.0.1:0` for an OS-assigned loopback port, or to `""` to dial out only.

## 5. Verifying

Watch the origin daemon's log for the re-export registration:

```
module registered module_id=fed:<serving-fp>:stub ...
```

From the origin computer, call `stub_echo` through that re-export and check the
result against the serving module's configured reply. Call `stub_hidden` on the
same re-export and check that it is refused with `fed_not_exposed`.

Health: the `callosum` module's health report carries per-peer tunnel state in
its metrics payload under `peers`. States include `dialing`, `awaiting_dial`,
`established`, `dormant`, `away`, `unpaired`, `fed_suspended` and
`closed:<reason>`. Status is `failing` when no peer is available and at least
one is down, and `degraded` when some peers are down. `awaiting_dial`,
`unpaired` and `away` count as neither available nor down. Read it with the
subc probe tool:

```sh
~/.local/share/cortexkit/bin/subc-probe \
  --subc ~/.local/share/cortexkit/run/subc-connection.json \
  --health-probe callosum
```

`subc-probe` is not on `PATH`, so call it by its full path. `--subc` is
required; `subc-probe --health-probe <id>` alone does not run.

A device-removal bus outage also degrades health, with reason
`bus_unreachable`, once publishes have failed continuously for 60 s. The next
successful publish clears it. If the bus reports that no hub is configured,
the metrics show `bus: "not_set_up"` instead; that state does not degrade health.

Refused inbound handshakes are silent on the wire (zero bytes, no log line per
refusal) and never degrade health, but they are counted. At most once a minute
the log carries one INFO line on target `runtime`, like `dropped inbound
handshakes in the last minute count=7 msg1_rate_count=5
source_half_open_count=2 global_half_open_count=0 source_count=2`. The health
payload carries lifetime totals per reason
(`inbound_handshakes_dropped_msg1_rate`,
`inbound_handshakes_dropped_source_half_open`,
`inbound_handshakes_dropped_global_half_open`) and the time of the last
refusal (`inbound_handshakes_last_drop_unix_ms`, null when there was none).
Neither the log line nor the payload contains an address. When a phone cannot
connect directly, these numbers tell whether the limiter dropped it.

## 6. Partition behavior (what you will see)

- When the serving daemon dies, the origin sees the transport loss at once. A
  silent drop, such as a cut at the packet level, is detected within three
  times the peer's keepalive interval.
- On teardown, the origin's callosum withdraws every `fed:<fp>:*` provider.
  Open routes get GOODBYE, `route.open` returns `unknown_module`, and calls in
  flight fail with `fed_partition`.
- The dialer redials with backoff from 1 s up to 60 s, with ±20% jitter.
  Restoring the link needs no operator action; the catalog registers again on
  the next snapshot.
- When this computer wakes up, it doesn't wait for any of these limits. Within 5 s it
  logs `this computer slept` with `slept_ms`, checks its connection to the CortexKit
  service, closes the sessions whose peer was silent for longer than the window, dials
  again from the shortest backoff, and publishes a new address at once. It reads its
  addresses again 5 s and 15 s later, because the network often comes up only then.
  Approval requests and open computer pairing windows whose time ran out during the
  sleep end. An address that is only missing isn't withdrawn at these looks; if it stays
  away, the ordinary checks withdraw it 75 s after the wake. A busy computer or a
  corrected clock can log the same line; it does no harm.

To test a partition for real, note that `ufw deny` does not cut an established
session, because connection tracking lets established flows bypass new deny
rules. Drop packets on the serving side instead:

```sh
iptables -I INPUT 1 -p tcp --dport 7841 -j DROP
iptables -I OUTPUT 1 -p tcp --sport 7841 -j DROP
# ... watch the origin detect the loss ...
iptables -D INPUT 1 && iptables -D OUTPUT 1
```

## 7. Confidentiality spot-check

On the serving computer, capture traffic during a burst of calls and search it
for anything that should only appear inside the tunnel:

```sh
tcpdump -i any -w /tmp/fed.pcap "tcp port 7841" &
# run the acceptance test, then:
tcpdump -r /tmp/fed.pcap -A | grep -ciE "<tool name>|<result text>|fed_not_exposed"
# must print 0
```

## 8. Teardown

Stop the daemons, which own the module processes, then remove any temporary
test directories. The managed store keeps the device incarnation and the effect
counters. Delete it only if you intend to reset the device's federation state.
The next start then mints a fresh incarnation. Peers treat it as a new effect
scope, which is safe but discards the memory that refuses duplicates.

## Verifying the audit chain

`ck callosum audit [--store /path/to/store.db]` prints the latest 100 rows,
read-only, with readable minute, count and latency fields for `read_summary`
rows. Without `--store`, it uses `FED_STORE_PATH`, then the usual data-home
store. Listing is not verification: use the independent verifier described
below to check integrity.

Successful allowed pure reads do not produce one `allowed` row per call.
Instead they produce one `read_summary` row per peer, module, operation and UTC
minute. Mutations, every refusal, errors, ambiguous outcomes, replays,
subscriptions opening and ending, pairing, roster changes and all other events
stay individual rows. A summary's JSON detail carries `minute_start_unix_ms`,
the successful `call_count`, `error_count`, `errors_recorded_individually`, and
the minimum, maximum and total latency in ms. Errors are still recorded as
individual rows, and they are not included in `call_count` or the latencies.
The peer, module and tool columns keep their meaning. An empty incarnation and
`seq=0` mean there is no individual effect to look up. Successful reads drop
individual effect IDs, completion timestamps and latency samples. Bodies were
never recorded. See fed-wire §8.4 for the exact field contract.

Counts stay in memory only for the open UTC minute by the wall clock. Every
other minute is closed and written: at the minute boundary, or at once when the
daemon finds the clock has already moved past it. That includes counts recorded
before the wall clock was set back, which are written as soon as the step is
noticed instead of waiting for the clock to reach their minute again. A drain or
shutdown writes the open minute too. A crash can therefore lose the
acknowledged read counts of the open minute and of a closed minute whose commit
has not finished; this is accepted because reads change nothing. A count is
taken before the read's reply is handed back to its caller. While the store commits normally, a
read in a later minute is acknowledged only after the closed minutes before it
are committed.

The accumulator holds at most 1,024 distinct keys; reaching that cap flushes
early. The input queue also holds at most 1,024 entries and applies
backpressure rather than discarding. A capacity flush, drain or shutdown, or a
delayed completion that crosses a minute boundary or a clock adjustment, can
produce several partial rows for one key and minute. Add their counts and total
latency, and take the minimum and maximum of the latency bounds. Buckets with
only errors have zero successful calls. All summaries go through the single
writer that appends to the audit hash chain, so they are chained like every
other audit row. Once a summary commit fails, its rows
wait in memory and are retried every second, and reads are acknowledged at once
instead of waiting: a store that cannot commit never holds back successful
replies. The waiting rows are capped at 8,192; past that the oldest are dropped
and counted. Individual mutation and refusal writes continue on their own paths.

A failure to append audit rows is logged loudly; investigate it like a failure
of individual rows. Health metrics report summary rows still waiting and those
dropped under `audit.read_summaries` (`unwritten_rows`, `dropped_rows`,
`dropped_reads`), and failed audit commits under `audit.writes`
(`failed_commits`, `last_failure_unix_ms`, `failing`). Health is degraded with
"Device activity history isn't being recorded; see the Connected Devices log"
while the newest audit commit has failed, and for the rest of the daemon's run
once any read counts were dropped.

To count calls, add `SUM(json_extract(detail, '$.call_count'))` over
`read_summary` rows to any historical `allowed` rows; `COUNT(*)` measures rows,
not calls. Health's "days actually kept" uses the oldest retained audit
timestamp, and a summary is dated at its minute start, not at its later flush.
The retention policy is 30 days, with a warning when the size cap cuts into it.

Age pruning trusts the wall clock only as far as real time allows. The daemon
stores how far age pruning has got, and a running daemon may move that point
forward by at most four times the time it has been running; a restart grants
nothing. It writes that point before age pruning deletes rows, and otherwise
once the point has moved an hour, so an idle daemon does not write to the store
every wake; after a restart age pruning may resume up to an hour behind, which
only prunes less. A clock set months ahead therefore erases at most four days of rows
per day of uptime instead of the whole log, while lag left by downtime still
catches up. The row cap applies regardless. The reverse case is accepted:
rows written while the clock was behind carry old timestamps, so once the
clock is right they can be pruned by age right away.
For example, 6,000 reads a minute from three devices on one operation produce
three rows a minute, not 6,000. Auditing successful reads does no store I/O or
locking per call; admission still reads the serving ledger.

Each serving refusal that has an audit row keeps one row per refusal. Read the
reason with `json_extract(detail, '$.code')` on rows where `json_valid(detail)`
is true. For example, a refused share call has `decision = 'refused'` and
`outcome = 'error'`, and `detail` names the `fed_*` code. Framed forwarder
refusals that recorded a payload length include it as `payload_bytes` in the
same JSON object. Rows written by older releases may lack these fields. The
`runtime`, `forwarder` and `subscription` INFO logs give the peer, module,
operation (when known) and code, without arguments, result bodies or payloads.

`scripts/verify-audit-chain.py` verifies the `fed_audit` hash chain in a live
store. It checks two independent properties and reports them separately:

- **Payload integrity:** it recomputes each row's hash from the row's contents
  and compares it with the stored `row_hash`, according to the row's
  `hash_version`. Versions 1, 2 and 3 have different preimages, and stores
  written by older releases can contain version 2 rows.
- **Link continuity:** each row's `prev_hash` matches the previous row's stored
  `row_hash`, and the checkpoint seam after a prune matches too.

The script implements the schema's hash rules independently of the daemon's
own verifier, so a bug in one implementation is unlikely to be repeated in the
other.

    python3 scripts/verify-audit-chain.py              # the installed daemon's store
    python3 scripts/verify-audit-chain.py /path/to/store.db

Exit codes: `0` means the chain is intact. `1` means a problem was found: a
payload mismatch, a link break, a seam break, or an unsupported `hash_version`.
`2` means the script refused: it could not prove that it is able to detect a
break, so it makes no claim either way.

Link continuity alone does not verify the payloads. If a row's `decision` or
`outcome` changes but its `row_hash` stays the same, every link still matches.
Recomputing each row's hash catches changes to its contents.

**Run it before the first retention prune.** The prune seals a boundary hash and
roots all later verification at that seal, so a break below the boundary can
never be detected after the prune runs. That window closes once.

**The positive controls are built in and cannot be skipped.** The script
injects five separate mutations into in-memory copies of the real rows, and
requires each to be detected before it prints a verdict; otherwise it exits 2.
Without such controls, a checker that reports "0 breaks" cannot be told apart
from one that cannot detect breaks at all.

| Control | Why it is separate |
|---|---|
| Payload mutation in a `hash_version` 2 row | The v2 and v3 preimages differ, so a v3-only control would pass against a broken v2 path. |
| Payload mutation in a `hash_version` 3 row | Proves the current hash path. |
| A detail value added to a version 2 row | Version 2 rows cannot carry detail, so this must be reported. |
| Mutation of the final row's `row_hash` | Nothing links to the last row, so a link walk cannot see it. |
| Mutation of a `prev_hash` | Proves the link check. |

When the store has no row of a hash version, that version's controls run on a
fixed, independently encoded vector instead, and the output says so ("no
hash_version 2 row in this store; its controls run on a fixed vector"). Current
writers emit only v3, so every fresh store, and every store whose v2 rows were
pruned, takes that path. The v2 code still has to be proven, because a copy of
an older store carries v2 rows. A store with fewer than 3 rows is refused.

The controls first walk the chain to establish a baseline and then compare only
findings that the mutation newly causes. A store that already has a genuine
break therefore does not make a control fail, which would silence the tool on
the one occasion it matters most.

Include the `-wal` and `-shm` sidecars when you copy a store in WAL mode. The
script opens the database with `mode=ro`, which fails if a required sidecar is
missing.

A copy made with `.backup` is in WAL mode without sidecars, so `mode=ro` refuses
it. Run `PRAGMA journal_mode=DELETE;` on the copy, never on the live store,
before you verify it.

### When the daemon finds a break

Each retention prune verifies the rows it is about to delete. When one fails
verification (a damaged disk, someone editing the database), including a row
whose columns cannot even be read, or a row that is present again at or below
the seal, the daemon first copies exactly the rows it is about to delete,
column for column, into a new file in the `audit-breaks` folder beside the
store, named `audit-break-<store incarnation>-<row id>.jsonl`. An existing file
is never replaced; if the name is taken by a file holding other rows, the new
file gets a `-<n>` suffix. A file that already holds exactly the same rows was
written by an earlier attempt at the same break whose sealing failed, and is
reused rather than copied again. A
store recreated in the same folder has a new incarnation, so its files never
take an older store's names. The file is readable by your account only. Its
first line holds the store incarnation and the seal the rows chain from; each
following line is one row as stored (text that is not valid UTF-8 appears as
`{"invalid_utf8_hex": ...}`). Then it appends an audit row with
`decision = 'audit_chain_break'` whose detail names the row id and the file,
moves the seal past the broken row (or keeps it, for rows below the seal) and
keeps pruning, so the log stays within its size cap.

The store creates the `audit-breaks` folder when it opens, and engram's backup
catalog includes it, copied after the store.

Health reports `"reason": "audit_chain_broken"` with the newest break's
`row_id` and `evidence_file`, and `unacknowledged_breaks` with how many there
are, until you acknowledge them, including across restarts. Keep the files,
examine them (`scripts/verify-audit-chain.py` checks a live store, not these
files; compare the rows by hand or with your own tools), then run:

    ck callosum audit acknowledge-break [--store /path/to/store.db]

It prints every break it clears with its file. This clears the health reason
and nothing else: the evidence files and the audit rows recording the breaks
stay. It works while the daemon runs; health updates within about 30 seconds.

If the daemon cannot write the evidence file (for example, the disk is full or
the folder is read-only), or cannot seal past the break after writing it, it
deletes nothing and stops pruning the audit log until it restarts, and health
reports the break without an `evidence_file`. Fix the cause and restart the
daemon; the next prune finds the break again and preserves it, reusing a file
the earlier attempt wrote. A damaged hash on the newest row does not stop new
rows: they chain from the damaged value as stored, and the prune that reaches
that row preserves it as a break like any other.

On Windows the evidence file's contents are flushed to disk before the store
commits the prune, but Windows offers no way to flush a folder, so a power cut
right after the commit can lose the file's folder entry. Every other file
callosum writes atomically on Windows has the same limit. On Linux and macOS
the folder is flushed too.

## More than one .lease file in the store directory

The store lease is named after the module's identity, not the database file
path: `fnv1a_hex(module_id \x1f backend \x1f scope_key)` names the file. So when
a module is renamed, the old identity's lease file stays behind, and both files
sit in one directory next to one database. For example, after a module named
`old-name` is renamed to `callosum`, the directory holds the live lease of
`callosum` and an orphan lease of `old-name`.

Do not delete the orphan. Nothing holds it, so it is harmless, and removing it
fixes nothing: the hazard comes from the identity-derived name, not from the
leftover file.

The hazard matters for offline procedures such as a trust import. A tool run
with a wrong or old module id acquires a different lease and believes it is the
only writer, while the running daemon holds its own lease on the same
`store.db`. Two writers then each believe they are alone and contend for one
file under different names. This is why offline procedures require the daemon
to be stopped, and why tools derive the module id from configuration rather
than from operator input.

If you see more than one lease file, identify the live one by module id, not by
timestamp: after a rename, the orphan can be newer than the live file if the old
identity ran more recently. This prints the live file name for `callosum` with
the SQLite backend and the default scope:

    python3 -c 'h=0xcbf29ce484222325
    for b in ("callosum\x1fsqlite\x1fdefault").encode():
        h^=b; h=(h*0x100000001b3)&0xFFFFFFFFFFFFFFFF
    print(f"{h:016x}.lease")'

## Re-keying a paired local peer

**To this system, a re-key is the same as replacing the computer.** The Noise
static key is the identity of each computer. No durable object outlives it and
says "same computer, new key". Two things may look like one, and neither is:
`fed_identity.incarnation` belongs to the store (it changes when the store is
recreated and survives a genuine re-provision, so it is wrong in both
directions), and `device_binding` is keyed on the static key itself.

So only the operator can assert that a computer continues across a key
rotation. The old and new keys have no cryptographic or durable relation. That
is why the procedure below is a ceremony rather than an automatic migration, and
why any external system that binds an identifier to a computer here must take an
operator action to rebind it after a key change. An automatic rebind would
assert something the system cannot know.

A device that regenerates its identity becomes a different peer. Examples are
an app reinstall that clears the phone's keychain, a wiped store, or a new key.
Adding the new key to the paired-device list does not grant trust. The roster
is the trust authority, so an unconfirmed key is refused with:

```
accepted peer has no roster authority; refusing connection peer_id=<fp>
```

and the connection closes without a `bye`. This is a new, unconfirmed key, not
an open session that the computer closes because it unpaired the old device.

### Do this

If you set a computer up again and it still has the same computer ID, try
`ck callosum pair --computer` first. If it names the earlier pairing before
asking whether the codes match, answering yes can end that pairing and start a
new one with the usual defaults. It won't take the place of a connected computer.
If the earlier device is a different computer you still use, decline instead.
For other devices, or when replacement isn't offered:

1. Unpair the old device with `ck callosum unpair <name or fingerprint>`
   (add `--yes` without a terminal). Unpairing removes the device from this
   computer's device settings and retires its roster row together. If the
   pairing then still fails with `machine_already_paired`, it names the device
   that has the machine ID: unpair that one too. Don't do that if the named device
   is another computer that you use: see the next section.
2. Pair the new device: use `ck callosum pair --computer <name or fingerprint>`
   for another computer, or `ck callosum pair --qr --class phone`
   for a phone, with `--group <group>` if it had a permission group. Compare what both devices show and approve the pairing through
   the daemon.

No restart is required. The roster poller re-reads durable rows every 15
seconds (the default keepalive interval, `DEFAULT_KEEPALIVE_MS`) and publishes
them into the live authority, so the peer is admitted within about 15 seconds.
Other peers are untouched, which is the reason to do this rather than wipe the
store and migrate again.

### A copied computer can't be paired

`machine_already_paired` between two computers that both run means that one is a
copy of the other: a cloned disk or virtual machine, or a server made from an
image. A computer refuses its own copy as well. If the copy was made after CortexKit's first start, it has the machine ID
of the original, and its vault, its message bus account and its place for backups
as well. No step makes such a copy a computer of its own, and unpairing the
original only moves the problem to it. Install CortexKit on a system that never
had it. To make several servers from one image, make the image before CortexKit's
first start.

A copy can also have the key of the original, and then no pairing tells you, because
the two are one computer for everybody else. That happens when the whole home folder
moves to a new computer and the key of the vault comes along, as with Apple's Migration
Assistant, and also with a cloned disk. If both run, the account service closes the
connection of one whenever the other one signs in (close code `4002`). The log says
`4002 superseded` each time. After the second time within an hour, health is degraded
with "Another computer uses this computer's CortexKit identity", and
`callosum.devices_read` has `"identity_in_use_elsewhere": true` in `self`. Stop
CortexKit on the computer that shall not go on, with `ck setup --uninstall` there, and
never start it there again. The right order for a move is in
[Move to a new computer](module/callosum.md#move-to-a-new-computer).

### Retire the old key after re-keying

Unpairing already retires the old key. For a device that is still paired here,
run `ck callosum unpair <name or fingerprint>` instead: `roster retire` refuses
a configured device. If the key remains only on the roster, list and retire it
with `roster list` and `roster retire` below. Those two commands use `--store`,
else `FED_STORE_PATH`, else the daemon store.

```
ck callosum roster list --store <store.db>
```

Copy the old key's full `peer_pubkey_hex` and its `roster_version` from the
output. The `profile_peer` column must say `no` for the key you retire. Then
retire that exact row with the version you just read:

```
ck callosum roster retire \
    --pubkey <old-peer_pubkey_hex> --expect-version <roster_version> \
    --store <store.db>
```

The pinned version makes the command refuse if a concurrent pairing changed the
row since you listed it. In that case, run `roster list` again, and retry only
after confirming that the row is still the key you mean to retire and that it is
not configured. Retirement removes the roster row and its supersession
watermark together. It deliberately leaves any rendezvous tombstone in place,
because a permanent ban is not a trust grant.

Retirement also appends one line to `<store-dir>/roster-retirements.jsonl`,
beside the store, before the deleting transaction commits. That file lets a
later `trust import` (see "Restoring trust from a backup") apply the retirement
again when the restored snapshot predates it. The snapshot carries the old row
and nothing saying it was removed, so without the journal a restore would give
the retired key its trust back. Do not delete or edit the journal. A re-pair of
the same key appends its own line, and the last line for each key wins. The
serving module reads the journal at each start as well, before it lets anybody
in: a device whose last line is a retirement that the store doesn't know is
unpaired again, for example after an older copy of `store.db` was put back. The
log names the device, and health says that it happened. A journal that can't be read ends no pairing, and
health says so. If an older copy of the store was put back as well, its devices
stay refused until the journal can be read again (see "Restored devices wait for
the account"). Limit:
if the whole computer is lost, the journal is restored from the same backup as
the store and has the same gap; only a store replacement on a surviving
computer is covered.

A power cut during an append can leave the journal ending in a partial line
with no newline. Callosum treats that line as never written: an import applies
the complete lines, and the next append cuts the partial line off first (it
logs once when it does). A partial retirement line belongs to a retirement that
never committed, so nothing changes. A partial re-pair line can belong to a
re-pair that did commit; without it, a later restore retires that device again,
and you pair it again. Either way nothing you removed comes back.

### Do not hand-write the roster row

A re-key is structurally a first contact: there is no roster row for the new
key and no supersession lineage. The pairing ceremony therefore inserts a
`local_verified` row at version 1 with every organization column NULL. A
hand-written row would have the same shape, which is what makes the shortcut
tempting.

The difference is that the ceremony runs the expiry check, the lineage
comparison, the grant and the consumption of the ceremony in one immediate
transaction. Permanent trust therefore cannot outlive the window that authorized
it, and a stale concurrent ceremony fails instead of granting twice. A manual
INSERT gets the row right and these guarantees wrong.

### What to expect after re-keying

- `ck callosum devices --store <store.db>` lists paired devices that the account
  doesn't list any more, and peers that re-enrolled and need re-pairing, not all
  local peers. Any other locally verified peer is deliberately absent.
- The stale roster row for the old key can stay for a while. Use
  `ck callosum roster retire` once the key is absent from the paired-device list and the
  standing local trust grant should be removed.
- The verify code is derived from both keys, so it changes when the peer
  re-keys. A code remembered from the previous identity will not match.

## Restoring trust from a backup

The store is one file per computer, and it holds two kinds of state with
opposite restore rules:

- **Trust:** the roster, supersession watermarks, tombstone history,
  per-organization authority and the peer-memory tables. A person confirmed
  this state and it cannot be rebuilt from the cloud, so it is restored.
- **Everything else:** the exactly-once ledger, the audit chain, the counters
  and the store identity. These are not part of a trust restore. A restored
  audit tip would let new rows chain from it with a silent gap.

Putting a backup copy of `store.db` in place is still unsupported: it brings
back old audit and trust history even though Connected Devices starts with a
fresh effect incarnation and ledger epoch. If it happens all the same, the next
start notices it and holds the paired devices (see "Restored devices wait for the
account").
The only supported restore path is `ck callosum trust export` from the backup,
followed by `ck callosum trust import` into a fresh store.

- Restart Connected Devices after resuming a VM snapshot that includes memory
  or a hibernation image. The resumed process does not start a fresh namespace
  until restarted.
- Check the device list after any restore. Pairings and access choices from
  the backup can come back, including devices removed since the backup.

Procedure (stop the daemon first; the import refuses if any lease in the
directory is held):

```
# 1. Place the backup somewhere that is not the canonical directory.
mkdir -p /tmp/scratch && cp <backup>/store.db /tmp/scratch/store.db

# 2. Export the trust document from the scratch copy.
FED_STORE_PATH=/tmp/scratch/store.db ck callosum trust export /tmp/trust.json

# 3. Import at the canonical path. The target must have no ledger, audit or
#    counter rows: a fresh directory, or a store that has never served.
ck callosum trust import /tmp/trust.json --into ~/.local/share/cortexkit/callosum
```

The import mints a fresh incarnation, rebuilds the tombstone cache from
history, applies every retirement in `roster-retirements.jsonl` beside the
target again (see "Retire the old key after re-keying"), verifies the result,
and writes `trust-import.json` with the source incarnation and the document
digest. A refusal before the trust transaction commits leaves trust state
unchanged. If verification or writing the receipt fails after the commit, the
command says that the trust import committed and names the failed step. Do not
retry in the same directory: inspect the result or move the target aside and
import into a fresh directory. A computer whose device key survived the loss
of its store should re-enroll instead of importing.

Then start Connected Devices and sign in with `ck account login --pair`. The backup
names the account, but the sign-in itself isn't in it. Until then, health says that
this computer has to sign in again, and the restored devices stay blocked. The new
sign-in must present the account key from the backup. An account's key never changes by
itself. If the sign-in says that it differs, stop and ask for help at cortexkit.io/support.

Step 2 records a machine id in the trust document: the one stored in the
backed-up store (`fed_identity.machine_id`, written by the daemon that served
it), never the id of the computer running the export. A store served only by a
daemon that sent no machine id records none. The import compares a recorded id
with the importing computer's machine-id file (`<data home>/cortexkit/machine-id`,
32 lowercase hex characters). It refuses when the file is missing, malformed or
holds a different id. A document with no recorded id is not compared. The
refusal names the recorded id. When this computer is the restore of the
computer the backup came from, give it that id back:

```
# 4. Only if step 3 refused because of the machine id. <recorded-id> is the id
#    the refusal names. adopt writes the machine-id file that the import
#    compares against, so the import can run straight after it.
ck machine adopt <recorded-id>
ck callosum trust import /tmp/trust.json --into ~/.local/share/cortexkit/callosum

# 5. Start the daemon. It reads the adopted id from the file and records it
#    in the store.
```

Do not adopt the id that the refusal names when this computer is not the
restore of the computer the backup came from. Peers that paired with that
computer would then see this one under its name.

### What a restore brings back

A restore brings back the access settings exactly as they were in the backup:
sharing switches, device-access choices and permission groups. A change you
made after the backup, such as turning a switch off or narrowing a group, is
not reapplied; check those settings after the restore. The only later changes
the import reapplies are the retirements and unpairings recorded in
`roster-retirements.jsonl` beside the target.

### Restored devices wait for the account

The account tells each computer about a removed device once, and the computer
forgets the notice after acknowledging it. A store restored from an older
backup therefore does not know about devices removed from the account since.
So every device the import restored, of any type, is refused new connections
and gets no pushes until either:

- the computer connects to the account and receives its signed list of the
  account's devices, bound to this computer's account, and that list includes
  the device, or
- you pair the device again. A phone or desktop app needs nothing else. Another
  computer still lists this one as paired and refuses to pair with it, so unpair
  this computer on the other one, then pair the two again. You don't have to unpair
  the other computer here.

A device missing from the account's list stays refused, across restarts. In
health its tunnel shows `closed:restore_unconfirmed`, and the log names it once
per daemon start. Phones and desktop apps that are not in the account's device
list, and computers that belong to another account or to none, need to be
paired again after a restore. When the daemon starts on a computer that is
definitely not signed in to an account (rendezvous is off in its settings, or
no device sign-in is recorded), no account can have removed anything from it,
so it releases every restored device and logs each one. A sign-in it cannot
read, for example because the vault does not answer, keeps the devices held. A
computer from which an account has ever removed a device is the exception described
below.

The same hold applies if somebody put an older copy of `store.db` in the store's
place. The store has an id that changes at each start, whenever the account removes
a device and whenever a pairing is ended here, and `store-instance.json` beside it
names the id. A start that
finds a store with another id holds all of its paired devices and logs how many.
Without the file, for example at the first start of a version that writes it, the
start judges nothing. A file that can't be read counts as another copy. Do not
copy, edit or delete the file. It is only as good as what lies beside the store:
if the whole folder is put back from a backup, the file and the journal are as old
as the store, and nothing shows that it's an older copy.

The file also remembers whether an account has ever removed a device from this
computer. If it has, the devices of an older copy stay held on a computer that is
signed out as well, at this start and every later one, because the copy may be from
before the computer joined that account. The same goes for a trust import into a
folder that has the file. An import into a folder without it, for example on a new
computer, knows of no removal. It releases as described above only if the backup is of
a computer that was in no account. A backup that names an account can be older than a
removal by it, so its devices stay held until this computer has signed in again. Sign in
with `ck account login --pair`, so that the account's list releases the devices, or pair
them again as described above. Pairing with another computer needs
the sign-in, too. A computer from which no account ever removed a
device releases them as described above. If the file can't be read, it counts as if
an account had removed one. If it couldn't be written at the time of the removal
(the log says so), the next start adds the note from the store, unless an older
copy was put back before it.

If `roster-retirements.jsonl` can't be read at that start either, nobody knows
which of these devices you unpaired since. Then the account's list doesn't release
them, and neither does a start without an account. Mend the journal (`ck callosum
doctor` names the damaged line) and restart Connected Devices, or pair a device
again as described above, which releases it at once.

## Local prefrontal integration

The daemon catalog must register the prefrontal module as `prefrontal`.
Callosum sends agent inbox notices to that module ID. Flow display lookups go to
the `basal` module, which owns flow installs.
The local push and remote-provider operations require the caller identity
`reserved:prefrontal`, which the daemon stamps; a request body cannot supply
it. See [the local caller policy](push-wire.md#local-management-caller-policy).

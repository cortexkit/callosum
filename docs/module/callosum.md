# Connected Devices

Connected Devices (module id `callosum`) links your computers, phones and the
CortexKit desktop app. It pairs each device with the others you own and
connects them over end-to-end encrypted links. Your agents, approvals,
Credential Vault and notifications then work across all of them. You run it
on every computer under the CortexKit daemon, and you manage it with
`ck callosum` commands, the desktop app and the phone app.

## What it does

- **Pairs your devices.** Before a device is trusted, you compare a code on
  both screens. You choose each device's type when you pair it: `computer`,
  `phone`, `app` (the desktop app) or `sim` (a phone simulator used for
  testing). Connected Devices never guesses the type from a name or platform.
- **Connects them over end-to-end encrypted links.** Every link uses the Noise
  protocol and each device's own key. Devices connect directly on your local
  network or over the internet when they can. When no direct path works, the
  link runs through the CortexKit cloud relay, which forwards only encrypted
  bytes and never holds the session keys.
- **Lets one computer use another's modules.** A paired computer's modules show
  up on your computer under the name `fed:<fingerprint>:<module>`. You decide
  which tools and operations each device may call by giving it a permission
  group.
- **Pairs phones.** Pair a phone by scanning a QR code, or by picking the
  computer from your account's list on the phone and typing a code.
- **Shares features between computers with switches.** A module can offer a
  named sharing switch, such as `claustrum/vault` ("Use this computer's
  vault"). A switch gives one paired computer access to that set of
  operations. You turn switches on and off per computer.
- **Chooses your message hub.** One of your computers is the hub that your
  other computers' Message Bus connects to. You choose which one.
- **Delivers push notifications to your phones.** Notifications go through the
  CortexKit cloud. They are sealed to the phone before they leave your
  computer, so the cloud never sees their contents. It sees only routing
  details, the notification kind, and a generic title and text.

These modules use Connected Devices:

- Credential Vault: phones reach the vault for approvals and sealed secrets,
  and paired computers use each other's vaults through the `claustrum/vault`
  switch;
- Message Bus: it reaches the hub computer through Connected Devices and uses
  the `ckbus/hub` switch;
- Agents and Projects: hub moves use the `entorhinal/hub-move` switch;
- Agent Coordination: it sends push notifications and agent notices, and sees
  which paired computers offer which modules;
- Approvals: settings changes that need your approval can be approved on a
  paired phone;
- Chat Views: the desktop app calls its operations through the app's
  permission group.

## How to use it

Most commands talk to the running CortexKit daemon, so start it first. Commands
that read the store need the daemon to have run at least once, because only the
daemon creates the store.

### Join your account

A computer must be enrolled in your CortexKit account before it can pair with
your other devices by name. Enrollment needs a fresh sign-in by you. Save the
sign-in token and its sign-in context to owner-only files, then enroll within
five minutes:

```sh
ck callosum enroll \
  --account-file <sign-in token file> \
  --signin-context-file <sign-in context file> \
  --device-name "<name your other devices show>" --platform <linux|macos|windows>
```

Delete the two files right afterwards. If your account requires new devices to
be approved, the computer then waits for approval from one of your other
devices (see "Approve a new device joining your account"). To resume an
interrupted enrollment, run `ck callosum enroll --resume`. To give up on it,
run `ck callosum withdraw`.

### Pair a phone with a QR code

On the computer, run:

```sh
ck callosum pair --qr --class phone --expose-profile <group>
```

1. The command prints a QR code. It expires after five minutes.
2. On the phone, open **Add a computer** and scan the code, or paste it.
3. The phone shows four words. Type them on the computer, and approve the
   pairing when your computer asks you to confirm. A blank answer declines.
4. On the phone, answer **Yes, it accepted them**.

`--expose-profile` names the permission group the phone gets. Use `--class app`
for the desktop app. QR pairing needs an enrolled computer that the phone can
reach on your local network. If it can't, use the typed-code flow below.

### Pair a phone from your account's list

1. On the phone, open **Add a computer** and pick the computer from the
   **On your account** list.
2. On that computer, run `ck callosum pair`. It lists your account's unpaired
   devices by number. Pick the phone.
3. Choose its type (`phone`) and its permission group. The platform the list
   shows never chooses the type.
4. Compare the six groups of five digits on both screens. Type the code shown
   on the phone into the computer.

If the codes don't match, the command prints `That code doesn't match. Nothing
was paired.` and nothing is added.

### Pair two computers

Both computers must be enrolled in the same account. On one of them, run:

```sh
ck callosum pair --computer <name or fingerprint>
```

The command waits for the other computer to take part. It then shows a
comparison code and asks `Do they match? [y/n]:`. Answer `y` only if the code
matches the one on the other computer, then approve the confirmation prompt.
If a name matches more than one computer, the command lists the matches with
their fingerprints. Use the fingerprint instead.

Pairing two computers turns on three built-in sharing switches for that
computer: `claustrum/vault`, `ckbus/hub` and `entorhinal/hub-move`. Every other
switch starts off.

### Pair a phone or desktop app with another of your computers

Use this when the computer that will receive the new device (the target) isn't
the one in front of you. The two computers must already be paired.

1. On the target, allow the computer in front of you to add devices:
   `ck callosum remote-pair allow <computer> --classes phone,app`. Use just
   `phone` or `app` to allow one type. `--off` takes the permission away.
2. On the computer in front of you, run `ck callosum remote-pair devices` to
   list devices you can add. Then run
   `ck callosum remote-pair add <target computer> <device>`.
3. When it prints `Ready`, start pairing with the target on the phone or app.
4. Compare the six-digit code on both screens. Type `yes` only if they match.
5. For a phone, Credential Vault access stays on hold until you approve it on
   the target: run `ck callosum vault-hold clear <phone>` there.

### List your devices

- In the desktop app, open **Computers**. It lists your account's computers and
  shows which are paired and available.
- `ck callosum expose show` lists each paired device by name and key, with the
  tools and operations it may call.
- `ck callosum roster list` lists every trusted device key on this computer,
  with how it was trusted and whether it is still in your device settings.
- `ck callosum devices --store <store path>` lists unacknowledged "device
  joined" notices, and removed devices that are enrolling again and need
  pairing again. You can set `FED_STORE_PATH` instead of passing `--store`.

### Remove a device

- **Unpair a computer here.** In the desktop app, open **Computers**, expand
  the computer, and press **Unpair**, then **Press again to unpair**. This
  removes the computer from this computer's device settings and its trust.
- **Remove a device from your account.** Run
  `ck callosum devices remove <device key>`, where the key is the device's full
  64-hex-digit public key (for example from `ck callosum roster list`). To
  remove another device, add `--account-file <sign-in token file>`; the command
  shows that device's name and platform. Either way, it asks you to retype a
  12-digit code. If your account requires approval, the removal then waits
  until another of your computers approves it. To stop a pending removal, run
  `ck callosum devices removal-cancel <id>`.

Removal from the account is permanent; see "Security".

### Turn a sharing switch on or off

In the desktop app, open **Computers**, expand a paired computer, and use
**Turn on** or **Turn off** beside the switch. A switch that shows **Review**
has new operations waiting for your review.

From the command line:

```sh
ck callosum share <fingerprint> claustrum/vault on
ck callosum share <fingerprint> claustrum/vault off
```

Use the computer's full 32-hex-digit fingerprint. A unique paired device name
also works. An ambiguous name is refused and the error lists every match.
Turning a switch on asks for your approval. Turning it off doesn't.

### See what a device may do

- `ck callosum expose show` lists, for each paired device, the module tools and
  operations its permission group allows.
- The desktop app's **Computers** view shows each paired computer's sharing
  switches and whether each is on.
- A phone that proves it runs a release build also gets the app operations that
  your local modules declare. Only the computer (through the desktop app or
  `ck`), never the device the switch limits, can turn optional ones off or back on.

To change a permission group, edit it with
`ck callosum expose add|remove <file> --profile <group> --module <module> --tool <tool>`
(or `--operation <operation>`), and assign a group to a device with
`ck callosum peer set-profile <file> --peer <name> --profile <group>`.

### Choose the message hub

- `ck callosum hub show` shows the current hub and any conflict.
- `ck callosum hub set self` makes this computer the hub.
- `ck callosum hub set <name or fingerprint>` makes a paired computer the hub.
  This computer must already be paired with it.
- `ck callosum hub clear` stops using a hub.

`ck setup` makes a lone computer its own hub without asking. After that,
changing or clearing the hub asks for your approval. If two computers already
run different hubs when they pair, neither switches by itself. Pick the hub to
keep and run `ck callosum hub set` on the computer that must switch. To move a
hub's data to another computer, use `ck hub move`.

### Approve a new device joining your account

When your account requires approval, a new device waits until one of your
existing devices approves it.

- In the desktop app, open **Computers**, then **Device approvals**. Pick the
  request and press **Approve**, or **Cancel request** if you didn't start it.
- From the command line, run `ck callosum devices list` to see pending
  requests, then `ck callosum devices approve join <id>`. Type the 12-digit
  code shown on the joining device. To refuse, run
  `ck callosum devices cancel join <id>`.

Pending removals appear in the same list. Approve one with
`ck callosum devices approve removal <id>` (or **Remove now** in the app), or
refuse it with `ck callosum devices cancel removal <id>` (or
**Cancel removal**).

## Features

### How devices find and reach each other

- Devices try addresses on your local network first, then public internet
  addresses, then the CortexKit cloud relay.
- Your account's devices learn each other's addresses through the CortexKit
  cloud. Only devices enrolled in the same account can read them.
- A computer that listens for connections also announces itself on the local
  network as `_cortexkit._tcp` (mDNS), unless you turn that off.
- Phones and the desktop app connect to your computers. They don't accept
  connections or serve modules themselves.
- When a link drops, the computer reconnects by itself, waiting from 1 second
  up to 60 seconds between attempts.

### Router port mapping

When a computer listens for connections and uses the CortexKit cloud
(`/rendezvous`), Connected Devices asks your router to forward the listening
port to it, using UPnP. It then checks from the CortexKit cloud that the port
really is reachable before it shares the public address with your devices. The
mapping lasts one hour and is renewed every 30 minutes. Connected Devices
removes it when the computer shuts down or changes network, and when the
reachability check fails. If your router doesn't support UPnP, your devices
still connect on the local network or through the relay.

### Platform differences

Connected Devices runs on Windows, Linux and macOS. These parts differ:

- **Choosing the main network.** On Linux, Connected Devices reads the default
  route from the kernel's routing table. On macOS, it asks the `route`
  command. On Windows, it doesn't look up the default route, so local addresses
  are listed without that preference.
- **IPv6 addresses.** Connected Devices skips temporary and outdated IPv6
  addresses. On Linux, it reads these flags from the kernel. On macOS, it reads
  them from `ifconfig`. Windows doesn't provide them here, so a Windows
  computer shares no IPv6 addresses, only IPv4.
- **Router port mapping.** The public address check needs a connection bound to
  the network interface that faces the router. Linux binds by interface name
  and macOS by interface index. Windows can't bind this way, so a Windows
  computer doesn't share a mapped public address. Your devices reach it on the
  local network or through the relay.
- **Approval prompts.** The CortexKit daemon shows the prompt. On macOS, it's
  Touch ID or your account password. On Windows, it's Windows Hello, or your
  account credentials when Windows Hello isn't set up. On Linux, it's the
  system authentication prompt (polkit).
- **Sign-in files.** On Linux and macOS, `enroll`, `login` and `devices remove`
  refuse a sign-in or token file that other users can read. Windows has no
  such check, so keep those files private yourself.

## Security

### What it can reach

- **The network.** It listens on the address in `/listen_addr`, if you set
  one. It connects to the CortexKit cloud for your device list, addresses,
  relayed links and push notifications. It talks to your router for port
  mapping, and it announces itself on the local network with mDNS.
- **Your modules, for paired devices.** A paired device can call only the
  tools and operations in its permission group, plus the operations of
  sharing switches that are on for it. Everything else is refused. Of
  Credential Vault's operations, only a fixed set of approval and
  sealed-secret operations can be given to a device, and only a device paired
  as a `phone` may call them.
- **Its own local operations.** Most of its local operations accept only you,
  through the `ck` command or the desktop app. A few accept only one specific
  module, such as Message Bus or Agent Coordination.

### What it stores and where

- **Device keys and account credentials live in Credential Vault**, in a space
  only Connected Devices can read: this computer's identity key, its account
  device token, its push notification sealing keys, and any enrollment in
  progress. The identity key never leaves the computer and is never copied to
  another one.
- **The store** is a database at `cortexkit/callosum/store.db` in the CortexKit
  data directory. On Linux and macOS, that's `$XDG_DATA_HOME`, or
  `~/.local/share` when it isn't set. Windows uses its own data folder.
  It holds your paired devices and their types, pairing records, sharing
  switches, removal history, and a record of each device's calls. That record
  never includes call contents. Successful reads are counted per minute rather
  than recorded one by one.
- **Device settings** live in `fed-profile.json` (see "Settings").

### What it asks your approval for

Connected Devices asks the CortexKit daemon to confirm these actions with a
biometric or your device passcode before they take effect:

- pairing a phone or desktop app with a QR code, pairing two computers with
  `pair --computer`, and confirming a remote pairing;
- turning a sharing switch on;
- approving a new device joining your account;
- letting another computer add phones or desktop apps to this one
  (`remote-pair allow`), and lifting a phone's vault hold;
- choosing or clearing the message hub, except when `ck setup` makes a lone
  computer its own hub.

Approving a join or a removal also needs the 12-digit code of that device.
When a settings change needs your approval and the computer can't show a
prompt, the daemon can ask a paired phone instead. The phone signs your answer
after a biometric or device passcode check, and Connected Devices checks that
signature before it accepts the answer.

Turning a switch off, unpairing, and cancelling a join request don't need a
prompt.

### Known limits

- **One hop only.** A computer can use the modules a paired computer runs
  itself. It can't use modules that computer reaches on a third computer. To
  use a computer's modules, pair with it directly.
- **No relay through another computer.** Links go directly between the two
  devices, or through the CortexKit cloud relay. Never through another of your
  devices.
- **You set the device type at pairing.** Connected Devices never infers it.
  To change a device's type, pair it again. A device paired by an older release
  with no type can be given one with `ck callosum roster set-class`.
- **Removal is permanent.** Removing a device from your account records a
  signed removal that is kept forever. The device's links close and its
  connections are refused from then on. If it enrolls again, it shows up as a
  removed device that must be paired again. Pairing again starts without its
  old sharing switches.
- **mDNS is visible to your local network.** Anyone on the same network can see
  that this computer uses CortexKit. The announcement carries only a shortened
  key fingerprint, never the key itself. Turn it off with `/mdns_advertise`.
- **A `sim` device has no authority.** A phone simulator's key can be read by
  other programs on the same computer, so a device paired as `sim` can't make
  approvals.

## Settings

Connected Devices reads its settings from `fed-profile.json`, a plain JSON
file. The daemon passes its path in the `FED_PROFILE` variable. Commands that
read it use `FED_PROFILE` too, or `~/.config/cortexkit/fed-profile.json` when it
isn't set. Each key below is the field's JSON pointer in that file, without the parts you
choose: `/peers/expose_profile` is the `expose_profile` field of every entry
in the `/peers` list, and `/expose_profiles/share_operations` is that field of
every permission group. Connected Devices doesn't declare its settings to the
desktop app yet, so they're changed in `fed-profile.json`.

Connected Devices checks the file every 30 seconds. It applies these changes without a
restart: adding or removing a device, changing permission groups, and changing
a device's `expose_profile`. Renaming a device usually applies too. Other
changes take effect after you restart Connected Devices
(`ck module restart callosum`).
For a number field, leave the field out to get its default: `null` is refused.

### `/listen_addr`

Default: not set, so the computer only dials out and accepts no connections.
The address and port the computer listens on for connections from your
devices, for example `0.0.0.0:7841`. `ck callosum add-peer` writes
`0.0.0.0:7841` when it creates a new file without `--address`. Allow inbound
TCP on this port in your firewall. It's the only inbound port Connected Devices
needs.

### `/mdns_advertise`

Default: `true`. Announces this computer on the local network as
`_cortexkit._tcp`, so nearby devices can find it. Set it to `false` on a shared
network where you don't want others to see that this computer uses CortexKit.

### `/wan_port_mapping`

Default: `true`. Asks your router, through UPnP, to forward the listening port
to this computer, and shares the public address once the cloud confirms it's
reachable. It works only when `/listen_addr` and `/rendezvous` are set. Set it
to `false` to leave your router alone.

### `/rendezvous`

Default: not set. Connects this computer to the CortexKit cloud for your
account's device list, address sharing, the relay and push notifications.
Without it, there's no cloud discovery, relay or enrollment, and only the
devices listed in `/peers` can connect.

### `/rendezvous/account`

Default: `false`. Must be `true` whenever `/rendezvous` is present.

### `/rendezvous/control_url`

No default; required in `/rendezvous`. The address of the CortexKit cloud
service, for example `https://rdv.cortexkit.io`.

### `/rendezvous/relay_base_url`

No default; required in `/rendezvous`. The address of the CortexKit cloud
relay.

### `/rendezvous/device_token_path`

No default; required in `/rendezvous`. An older file location for the account
device token. Connected Devices imports a token found there into Credential
Vault and then deletes the file. New tokens go straight to the vault.

### `/rendezvous/allow_insecure_relay`

Default: `false`. Allows a relay address without TLS. Use it only with a
private test service.

### `/rendezvous/allow_insecure_enrollment`

Default: `false`. Allows enrollment over plain HTTP. Use it only with a private
test service. Connected Devices logs a warning at startup when it's on.

### `/device_key_path`

No default; required. An older file location for this computer's identity key.
Connected Devices imports a key found there into the vault and then deletes the
file. Keep the setting as it is; no new key is ever written there.

### `/audit_retention_ms`

Default: `2592000000` (30 days). Minimum: `3600000` (one hour). How long the
record of device calls is kept before old entries are removed.

### `/audit_max_rows`

Default: `500000`. Minimum: `1000`. The number of call records at which old
entries start being removed.

### `/expose_profiles`

Default: no groups. Your permission groups. Each group has an `expose` list of
entries, and each entry names a `module` and either a `tool` or an `operation`.
A device can call only what its group lists. Example:
`{"app": {"expose": [{"module": "occipital", "operation": "session.details"}]}}`.

### `/expose_profiles/share_operations`

Default: empty. Extra operations, each with a `module` and an `operation`,
that devices in this group may call during short-lived share sessions. Vault
operations aren't allowed here.

### `/remote_pairing/profiles/phone`

Default: not set. The permission group given to phones added to this computer
through `ck callosum remote-pair`. It must name a group in `/expose_profiles`.

### `/remote_pairing/profiles/app`

Default: not set. The permission group given to desktop apps added to this
computer through `ck callosum remote-pair`. It must name a group in
`/expose_profiles`.

### `/peers`

Default: empty. Your paired devices. Pairing commands and the apps add and
remove entries for you. Each entry has a display `name`, the device's
`public_key_hex` and a `bind_identity` with a `session` name. The name is for
display only and never identifies the device.

### `/peers/expose_profile`

Default: not set, which allows the device nothing. The permission group from
`/expose_profiles` that this device gets.

### `/peers/address`

Default: not set, which means the device dials this computer. A fixed
`host:port` this computer dials to reach the device.

### `/peers/max_body_bytes`

Default: `16777216` (16 MiB). Range: `4096` to `4294967295`. The largest call
or reply body accepted on this device's link.

### `/peers/max_in_flight`

Default: `64`. Range: `1` to `4096`. How many of this device's calls can run at
once.

### `/peers/max_subscriptions`

Default: `16`. Range: `1` to `64`. How many live watches this device can hold
open at once.

### `/peers/keepalive_interval_ms`

Default: `15000` (15 seconds). Range: `1000` to `60000`. How often the link
checks that the device is still there. A silent drop is noticed within three
intervals.

### `/peers/default_deadline_ms`

Default: `300000` (5 minutes). Range: `1` to `3600000`. The time limit put on
each call this computer sends to the device. It's also how long a call waits
for the link to come back.

### `/peers/reconnect_grace_ms`

Default: `90000` (90 seconds). Range: `1000` to `300000`. How long waiting calls
are held after the link pauses before they fail.

### `/peers/ledger_retention_grace_ms`

Default: `86400000` (24 hours). How long records of finished changes are kept
after the device confirms it has their results. These records make sure a
retried change never runs twice.

### `/peers/max_ledger_rows_per_peer`

Default: `4096`. Minimum: `1`. The most change records kept for this device.

### `/peers/max_ledger_bytes_per_peer`

Default: `268435456` (256 MiB). Minimum: `4096`. The most space change records
for this device may use.

### `/peers/ledger_dispatch_max_ms`

Default: twice `default_deadline_ms`, at most `7200000` (2 hours); `600000`
(10 minutes) with the default deadline. Range: `default_deadline_ms` to
`7200000`. The longest a change from this device may keep running on this
computer.

## Commands

You can also run each command as `ck-callosum <command>`, for example when
`ck` isn't installed. Commands that take `--store <store path>` also read
`FED_STORE_PATH`.

- `ck callosum --help` (also `-h` or `help`): lists the commands.
- `ck callosum --version` (also `-V`): prints the version and build commit.
  It touches no store, settings or network.
- `ck callosum fingerprint [--store <store path>]`: prints this computer's
  fingerprint.
- `ck callosum enroll --account-file <file> [--signin-context-file <file>] [--control-url <url>] [--device-name <name>] [--platform <platform>]`:
  enrolls this computer in your account.
- `ck callosum enroll --resume`: resumes an interrupted enrollment.
- `ck callosum withdraw`: withdraws this computer's pending enrollment.
- `ck callosum login (--token <token> | --token-file <file>) --account-key-id <id> --account-key-pubkey <hex>`:
  repairs or imports a device token that your account already issued.
- `ck callosum pair`: pairs a device from your account's list, comparing a
  typed code.
- `ck callosum pair --device <fingerprint> --class <phone|sim|app|computer> --expose-profile <group>`,
  then `ck callosum pair --device <fingerprint> --confirm-code <code>`: the
  same pairing in two steps, for scripts.
- `ck callosum pair --qr --class <phone|sim|app> --expose-profile <group>`:
  pairs a phone, simulator or desktop app with a QR code.
- `ck callosum pair --qr --attest <fingerprint>`: records that an already
  paired phone runs a verified release build.
- `ck callosum pair --computer <name or fingerprint>`: pairs two computers in
  your account.
- `ck callosum pair <file> --peer <name> (--window <seconds> [--peer-machine-id <id>] | --confirm-code <code>) [--class <type>] [--store <store path>]`:
  pairs a device you added by hand with `add-peer`.
- `ck callosum verify-code <file> --peer <name> [--confirm [--class <type>] [--store <store path>]]`:
  prints the code to compare for a device added by hand, and with `--confirm`
  confirms it.
- `ck callosum add-peer <file> --name <name> --pubkey <hex> [--address <host:port>] [--device-key <path>] [--store <store path>]`:
  adds a device to a settings file by its public key, for setups without the
  CortexKit cloud.
- `ck callosum peer set-profile <file> --peer <name> --profile <group> [--store <store path>]`:
  gives a paired device a permission group.
- `ck callosum expose show [<file>]`: lists each device and the tools and
  operations it may call.
- `ck callosum expose add|remove <file> --profile <group> --module <module> (--tool <tool> | --operation <operation>) [--store <store path>]`:
  adds an entry to a permission group, or removes one.
- `ck callosum remote-pair allow <computer> (--classes phone,app | --off)`:
  lets a paired computer add phones or desktop apps to this one, or stops it.
- `ck callosum remote-pair devices`: lists the phones and desktop apps you can
  add to another computer.
- `ck callosum remote-pair add <target computer> <device> [--class phone|app]`:
  adds a phone or desktop app to another of your computers.
- `ck callosum vault-hold clear <phone>`: lets a phone added through remote
  pairing use this computer's Credential Vault.
- `ck callosum share <fingerprint> <module>/<share> on|off`: turns a sharing
  switch on or off for a paired computer.
- `ck callosum hub show`: shows the message hub and any conflict.
- `ck callosum hub set <name or fingerprint|self>`: chooses the message hub.
- `ck callosum hub clear`: stops using a message hub.
- `ck callosum devices [--store <store path>]`: lists device-joined notices
  that need acknowledging, and removed devices that need pairing again.
- `ck callosum devices ack <fingerprint> [--store <store path>]`: acknowledges
  a device-joined notice.
- `ck callosum devices list`: lists pending join and removal requests.
- `ck callosum devices approve [join|removal] <id>`: approves a pending
  request after you type its 12-digit code.
- `ck callosum devices cancel [join|removal] <id>`: refuses a pending request.
- `ck callosum devices remove <key> [--rotate-token] [--account-file <file>] [--store <store path>]`:
  removes a device from your account, or with `--rotate-token` replaces
  another device's account token instead.
- `ck callosum devices remove --removal <id>`: confirms a pending removal by
  its id.
- `ck callosum devices removal-cancel <id>`: cancels a pending removal.
- `ck callosum roster list [--store <store path>]`: lists the device keys this
  computer trusts.
- `ck callosum roster retire --pubkey <hex> --expect-version <n> [--store <store path>]`:
  removes trust from an old key that's no longer in your settings.
- `ck callosum roster set-class <device> phone|sim|app|computer [--store <store path>]`:
  gives a type to a device paired by an older release that has none.
- `ck callosum trust export <file>`: saves the trusted-device records from the
  store named by `FED_STORE_PATH`, for example from a backup copy.
- `ck callosum trust import <file> --into <store folder>`: restores
  trusted-device records into a new store. Stop Connected Devices first
  (`ck module stop callosum`).
- `ck callosum audit [--store <store path>]`: prints the latest 100 records of
  device calls.

## Troubleshooting

### Health

Connected Devices reports its health to the CortexKit daemon as `ok`,
`degraded` or `failing`, with a one-line summary. The summary shows up to two
reasons, separated by `;`. The reasons are:

- **Waiting for the vault to load this computer's identity.** The vault isn't
  reachable yet, so Connected Devices can't load its key. Only health is
  served until it does. Check that Credential Vault is running.
- **No paired device can be reached** (failing). No device is connected and
  at least one paired device is down. Check this computer's network, then see
  the problems below.
- **No device connection is available** (failing). No device is connected and
  at least one link is down. Check this computer's network.
- **The device connection service refused the connection.** The CortexKit cloud
  refused this computer. When there are no paired devices, this makes health
  failing. Check that the computer is still enrolled in your account. If it was
  removed, enroll it again.
- **Device activity history could not be verified.** The record of device calls
  failed its integrity check. Keep a copy of the store file and report the
  problem.
- **A paired device last saw newer keys for this computer.** A paired device
  has seen a newer key for this computer than the one it has now. This usually
  means the computer was restored from an older backup. Until it's resolved,
  this computer doesn't send the older key to that device.
- **Message bus unreachable for N minutes.** Connected Devices couldn't publish
  device removals to Message Bus for at least a minute. Check that Message Bus
  is running. The reason clears after the next successful publish.
- **Could not read or apply saved device sharing settings.** `fed-profile.json`
  can't be read, or it changed in a way that needs a restart, or a change
  hasn't been applied yet. Fix the JSON if it's broken, or restart Connected Devices
  (`ck module restart callosum`).
- **N of M paired devices are unavailable** (or **A device is unavailable**).
  Some links are down while others work. See the problems below.
- **Could not find network addresses to share with paired devices.** The
  computer couldn't list its network interfaces. Check its network connection.
- **The network route for incoming device connections was lost.** The router
  port mapping was lost. Devices still connect on the local network or through
  the relay. Check your router's UPnP setting, or turn off `/wan_port_mapping`.
- **A connection to a paired device failed.** A link to a device hit an error.
  It reconnects by itself; if this stays, check that device.
- **Could not exchange shared feature lists with a paired device.** The lists
  of modules that two paired computers offer each other couldn't be exchanged,
  so some of that computer's modules may be missing here. The health details
  for that device name the reason.
- **A paired device's connection is paused.** A device stopped answering and
  its link is paused until it comes back.

A paired computer that's asleep, or a phone waiting to dial in, doesn't count
as unavailable.

### A phone can't connect

- For QR pairing, the phone must reach this computer on the local network.
  Check that both are on the same network and that `/listen_addr` is set. If
  it still fails, pair from your account's list instead.
- If the QR code expired (after five minutes), run the command again. If the
  command says a device used the code but wasn't added, someone may have
  photographed the code: run it again.
- Check that the computer's firewall allows inbound TCP on the port in
  `/listen_addr`.
- If the phone app was reinstalled and its stored keys were cleared, the phone
  has a new key and is a new device to Connected Devices. Pair it again.

### A computer behind carrier NAT

Carrier-grade NAT means your router has no public address of its own, so port
mapping can't make the computer reachable from the internet. Your devices then
connect through the CortexKit cloud relay instead. The link stays end-to-end
encrypted, so the relay sees only encrypted bytes. On the same local network,
devices still connect directly. Nothing needs to change; you can set
`/wan_port_mapping` to `false` to stop the router requests.

### A device shows unavailable

- Make sure the device is on, online, and running CortexKit. A sleeping
  computer reconnects when it wakes.
- Run `ck callosum devices --store <store path>`. A removed device that is
  enrolling again appears there and needs pairing again.
- A device that got a new key (a reinstall, a wiped store or a new computer)
  is a new device. Pair it again, then remove the old key with
  `ck callosum roster retire`.
- Check the health summary for a reason that applies to every device, such as
  the vault or the network.

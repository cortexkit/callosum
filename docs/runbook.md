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
# in subc-federation/
cargo build --release -p fed-module --bin fed-module --bin fed-cli  # both machines
```

The workspaces path-dep each other as siblings (`../subconscious`,
`../commons`); keep that layout when building on a fresh box.

## 2. Device identities

One keypair per machine, generated where it will live and never copied:

```sh
fed-cli keygen /etc/fed/device.key
# prints:
#   public_key_hex: <64 hex>   ← paste into the OTHER machine's profile
#   fingerprint:    <32 hex>   ← appears in fed:<fp>:<module> ids
```

The key file is written `0600`. Losing it is identity loss: peers pin the
public key, so a new key means re-exchanging profiles. `fed-module init` is a
one-release alias for `fed-cli keygen` and prints a deprecation warning.

## 3. Profiles + manual verification

`fed-cli` mutates plain JSON profiles on disk, then validates the result by
parsing it back through the real profile loader before replacing the file.

1. Create the serving profile on the serving machine. The first `add-peer` on a
   missing profile needs `--device-key`; when `--address` is omitted, the CLI
   seeds `listen_addr: 0.0.0.0:7841` so this side can accept inbound sessions.

```sh
fed-cli add-peer /etc/fed/serving-profile.json \
  --device-key /etc/fed/device.key \
  --name laptop \
  --pubkey <laptop public_key_hex>
```

2. Create the origin profile on the dialing machine. Supplying `--address`
   makes this profile dial the serving side.

```sh
fed-cli add-peer ~/.config/fed/origin-profile.json \
  --device-key ~/.config/fed/device.key \
  --name box \
  --pubkey <box public_key_hex> \
  --address 192.0.2.67:7841
```

3. Compare the verification code out of band on BOTH machines. The two commands
   must print the same 6×5-digit code.

```sh
fed-cli verify-code /etc/fed/serving-profile.json --peer laptop
fed-cli verify-code ~/.config/fed/origin-profile.json --peer box
```

A swapped-key simulation is the MITM drill: if either profile pins the wrong
public key, the codes differ. Do not confirm or expose anything until the
operators resolve the mismatch.

4. After the humans compare matching codes, mark the peer verified on both
   machines:

```sh
fed-cli verify-code /etc/fed/serving-profile.json --peer laptop --confirm
fed-cli verify-code ~/.config/fed/origin-profile.json --peer box --confirm
```

5. Add exposure only after both peers are verified. Before confirmation,
   `fed-cli expose add` exits 2 and refuses the mutation.

```sh
fed-cli expose add /etc/fed/serving-profile.json \
  --peer laptop \
  --module stub \
  --tool stub_echo
```

Management exposure uses the same command with `--operation usage.get` instead
of `--tool ...`.

`bind_identity.project_root` must EXIST on the machine that uses it — subc
validates it at `route.open`, so a missing directory fails calls, not
registration. CLI-created peers seed `bind_identity` with the current working
directory, harness `fed`, and session `fed-peer-<name>`; edit the JSON before
starting the daemon if a served module needs a different project root or an
accepted harness value.

The current fed-module reads the profile at startup only. Every `add-peer`,
`verify-code --confirm`, or `expose add/remove` updates JSON on disk
immediately, but you must restart the supervised fed-module before the new
routing state takes effect.

### Appendix — profiles are still plain JSON

Profiles remain plain JSON files. `fed-cli` is a convenience + validation layer,
not a second config format. If you need to inspect or hand-edit `listen_addr`,
`bind_identity`, or an exposure list directly, do it in JSON and keep the file
valid under `fed_core::profile::Profile::parse`.

## 4. Daemon config

Both machines run the fed-module supervised, with managed storage and the
`fed:` prefix reservation. In `subc.jsonc`:

```jsonc
{
  "version": 1,
  "storage": { "backend": "sqlite" },          // REQUIRED: fed-module refuses to run without managed storage
  "modules": {
    "subc-federation": {
      "program": "/path/to/fed-module",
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
cargo test -p fed-module --test wan_acceptance -- --ignored --nocapture
```

It proves the exposed call, prints a 20-sample latency ledger, and asserts
the typed `fed_not_exposed` refusal. Reference numbers: ~0.4 ms median
federated-loopback, RTT + ~6 ms across a real WAN.

Health: `supervisor.health_probe` on `subc-federation` returns per-peer
tunnel state (`dialing` / `awaiting_dial` / `established` / `closed:<why>`)
in the metrics payload; status is `failing` when every peer is down,
`degraded` when some are.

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
partition. Driver: `crates/fed-module/tests/wan_mutating.rs` (four
`#[ignore]` tests, run in this order). Rig setup is §2–4 with two
changes: the serving daemon supervises real `aft` (not the stub) and the
serving profile exposes `{"module":"aft","tool":"read"}` and
`{"module":"aft","tool":"edit"}`. The serving profile's
`bind_identity.harness` must be `fed:<origin-fingerprint>` (aft admits
`fed:`-class harnesses with an untrusted-tier posture). Seed the serving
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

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
cargo build --release -p fed-module              # both machines
```

The workspaces path-dep each other as siblings (`../subconscious`,
`../commons`); keep that layout when building on a fresh box.

## 2. Device identities

One keypair per machine, generated where it will live and never copied:

```sh
fed-module init /etc/fed/device.key
# prints:
#   public_key_hex: <64 hex>   ← paste into the OTHER machine's profile
#   fingerprint:    <32 hex>   ← appears in fed:<fp>:<module> ids
```

The key file is written `0600`. Losing it is identity loss: peers pin the
public key, so a new key means re-exchanging profiles.

## 3. Profiles

One JSON file per machine (path handed to the module via `FED_PROFILE`).
Serving side (listens, exposes):

```json
{
  "device_key_path": "/etc/fed/device.key",
  "listen_addr": "0.0.0.0:7841",
  "peers": [{
    "name": "laptop",
    "public_key_hex": "<laptop public_key_hex>",
    "expose": [ { "module": "stub", "tool": "stub_echo" } ],
    "keepalive_interval_ms": 5000,
    "bind_identity": {
      "project_root": "/srv/fed/peer-roots/laptop",
      "harness": "fed",
      "session": "fed-peer-laptop"
    }
  }]
}
```

Origin side (dials, consumes — `address` present means "dial this peer"):

```json
{
  "device_key_path": "~/.config/fed/device.key",
  "peers": [{
    "name": "box",
    "public_key_hex": "<box public_key_hex>",
    "address": "192.0.2.67:7841",
    "keepalive_interval_ms": 5000,
    "bind_identity": {
      "project_root": "/home/me/fed/peer-roots/box",
      "harness": "fed",
      "session": "fed-peer-box"
    }
  }]
}
```

Rules that bite:
- `bind_identity.project_root` must EXIST on the machine that uses it —
  subc validates it at route.open, so a missing directory fails calls, not
  registration.
- `expose` is deny-all by default; an empty list is a valid consumer-only
  profile.
- Exposure is per (module, tool). A tool absent from the list is invisible
  in the peer's catalog, not merely refused.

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

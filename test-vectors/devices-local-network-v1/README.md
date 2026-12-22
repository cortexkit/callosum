# Local network refused by macOS (v1)

`cases.json` holds two complete `callosum.devices_read` replies from callosum's
production reply builder, each with its `name`, `request` and `reply`. The keys,
names, addresses and times are synthetic.

- `refused`: macOS has refused `ck-callosum` the local network for at least a
  minute, so `self` carries `"local_network": "refused"`. Everything else is as
  usual: phones can still connect, and callosum's health stays good.
- `allowed`: the same computer after a send to the local network worked. The
  member is gone; nothing else changed.

`"refused"` is the only value. The member is absent, never `null`, in every other
case, which includes that callosum hasn't tried or can't tell. So absent means
"nothing to show", not "allowed". It is always absent on Windows and Linux.

A `callosum.devices_watch` snapshot has exactly the same shape as the reply, so
there are no separate watch samples. The watch sends a new snapshot when the
member appears and another when it disappears.

Generate a copy in an output directory from the repository root:

```sh
DEVICES_LOCAL_NETWORK_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --lib devices_watch::tests::devices_local_network_vectors_match_production -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.

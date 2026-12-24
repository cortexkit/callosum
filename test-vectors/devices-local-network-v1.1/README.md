# Local network refused by macOS, with the app's name (v1.1)

`cases.json` holds one complete `callosum.devices_read` reply from callosum's
production reply builder, with its `name`, `request` and `reply`. The keys, names,
addresses and times are synthetic.

- `refused_as_app`: as `refused` in [v1](../devices-local-network-v1/), but
  callosum runs in a macOS app. `self` also carries
  `"local_network_name": "Connected Devices"`, the name under which the person
  finds it in System Settings, Privacy & Security, Local Network.

The member never comes without `local_network`. When it's absent beside
`"local_network": "refused"`, callosum is a plain program and stands there as
`ck-callosum`. The samples of v1 stay valid.

Generate a copy in an output directory from the repository root:

```sh
DEVICES_LOCAL_NETWORK_NAME_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-module --lib devices_watch::tests::devices_local_network_name_vectors_match_production -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.

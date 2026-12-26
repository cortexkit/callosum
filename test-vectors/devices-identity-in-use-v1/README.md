# Another computer uses this computer's identity (v1)

`cases.json` holds one complete `callosum.devices_read` reply from callosum's
production reply builder, with its `name`, `request` and `reply`. The keys, names,
addresses and times are synthetic.

- `identity_in_use_elsewhere`: the account service has closed this computer's
  connection twice within an hour, because another one had signed in with the same
  key. Two computers have one identity then, for example after the home folder was
  copied to a new computer. `self` carries `"identity_in_use_elsewhere": true`.
  `self.rendezvous` is `connected` here, because this computer connects again each
  time and pushes the other one off.

The member is present only when it's true. It goes away an hour after the last
such close. A `callosum.devices_watch` snapshot has exactly the same shape as the
reply.

Generate a copy in an output directory from the repository root:

```sh
DEVICES_IDENTITY_IN_USE_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-runtime --lib devices_watch::tests::devices_identity_in_use_vectors_match_production -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.

# A computer that a pairing with all computers leaves out (v1)

`cases.json` holds one complete `callosum.devices_read` reply from callosum's
production reply builder, with its `name`, `request` and `reply`. The keys, names,
addresses and times are synthetic.

- `older_version`: the other computer is connected, but its version can't take a
  phone or app from another computer. Its row carries
  `"batch_left_out": "older_version"`. `callosum.remote_pairing_batch_open` doesn't
  offer it until it's updated.

The other value is `too_many`, which has no case here: one question names at most 16
computers, and this one comes after them. The member is absent when the computer
takes part. It's also absent on a computer that isn't connected, although a batch
leaves that one out, too: its `tunnel` isn't `established`. Treat a value that you
don't know as "left out, for another reason".

A `callosum.devices_watch` snapshot has exactly the same shape as the reply, and a
watch sends a new one when the member comes or goes.

Generate a copy in an output directory from the repository root:

```sh
DEVICES_BATCH_LEFT_OUT_VECTOR_OUTPUT="$PWD/vector-output" cargo test --locked -p fed-runtime --lib devices_watch::tests::devices_batch_left_out_vectors_match_production -- --exact
```

Without the environment variable, the same test compares the committed file
byte for byte. `SHA256SUMS` and `scan-vendored-ids.py` pin the published files.
Publish changed samples as a new version instead of editing these.

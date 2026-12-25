# Why the hub computer isn't connected (v1)

`callosum.leaf_bridge_open` refuses with `fed_bridge_unsupported` while this
computer has no session with the hub computer. `refusals.json` has the two bodies
with their `detail.reason`:

- `signed_out`: this computer isn't signed in to an account.
- `peer_away`: anything else.

Treat a missing or unknown reason like `peer_away`. All other bodies of the
operation are in `leaf-bridge-v1/ops.json` and are unchanged.

The code that answers ck-bus makes the file. To write a copy into a folder at the
checkout root (the test runs in the crate's own folder):

```sh
LEAF_BRIDGE_AWAY_VECTOR_OUTPUT=../../vector-output cargo test --locked -p fed-module --lib leaf_bridge_away_vectors
```

Without the variable, the test compares the committed file byte for byte. Publish
changed samples as a new version instead of editing these.

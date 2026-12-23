# Android proof vectors, version 1.1

`own-proof-read.json` replaces the file of the same name in
[`android-proof-v1`](../android-proof-v1/README.md). The other files there still
hold, and so does what it says about made-up values.

What changed:

- Every answer of `callosum.own_proof_read` has the new member `session_proven`.
  It says whether the session that asks is proven, which an approval needs.
  `state` and `reason` speak of what the computer has recorded.
- `accepted_session_without_proof` is new: the key counts, but this session began
  without a valid signature. The phone connects again, and the person does nothing.

In `iphone` the computer has the phone's App Attest key, and the session wasn't
signed with it. An iPhone with a proven session gets the answer of `accepted`.

The test that compares this file with production code is:

```sh
cargo test --locked -p fed-module --lib -- own_proof_read_vectors
```

To generate a new one into a folder outside this one, set
`ANDROID_PROOF_VECTOR_OUTPUT` to its absolute path. Published files never change;
a change is a new version of this folder.

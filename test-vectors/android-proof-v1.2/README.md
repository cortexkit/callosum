# Android proof vectors, version 1.2

`own-proof-read.json` replaces the file of the same name in
[`android-proof-v1.1`](../android-proof-v1.1/README.md). The other files of
[`android-proof-v1`](../android-proof-v1/README.md) still hold.

What changed: `iphone_vault_held` is new. The phone was added on another computer,
and nobody has allowed it to this computer's vault yet, so the answer has
`vault_held: true`. The member can stand beside every `state`, and is absent
otherwise. All other answers have the bytes of version 1.1.

The test that compares this file with production code is:

```sh
cargo test --locked -p fed-runtime --lib -- own_proof_read_vectors
```

To generate a new one into a folder outside this one, set
`ANDROID_PROOF_VECTOR_OUTPUT` to its absolute path. Published files never change;
a change is a new version of this folder.

# Remote pairing local operations, version 1

`ops.json` records direct management requests and representative outcomes from
Callosum's production handlers. It is separate from the peer protocol vectors
in `remote-pairing-v1`. See the local remote pairing section in `docs/push-wire.md`.

Check the bytes with `cargo test --locked -p fed-module --lib remote_pairing_ops_vectors_are_built_by_the_handlers`.
To regenerate in a new output directory, set `REMOTE_PAIRING_OPS_VECTOR_OUTPUT` to
an absolute output file path before that command.

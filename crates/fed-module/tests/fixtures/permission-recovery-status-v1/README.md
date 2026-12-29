# Permission recovery status (v1)

Cases contain the local caller, `callosum.permission_recovery_status` request,
and the bare reply or error issued by the production fleet management handler.
The test seeds durable incident state and provides checked display facts through
the same interface used by recovery workers. It does not record replies from
permission guards or Agents and Projects (`reserved:entorhinal`).
`SHA256SUMS` covers `cases.json`.

To regenerate under `crates/fed-runtime/recovery-status-generated`:

```sh
CK_CALLOSUM_WRITE_RECOVERY_STATUS_VECTORS=recovery-status-generated \
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib \
  recovery_status_vectors_match_production
```

These are requests and expected replies for independent replay, not evidence
of interoperability.

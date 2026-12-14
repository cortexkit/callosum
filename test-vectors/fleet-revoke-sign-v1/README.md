# Fleet revoke sign v1

`cases.json` records `callosum.fleet_revoke_sign` and
`callosum.fleet_record_status` from the production management handler, SQLite
store and carrier with a synthetic fleet and deterministic ids and times. See
[Fleet permission records: guard contract](../../docs/push-wire.md#fleet-permission-records-guard-contract).

Each case has a `caller` label and a `request` body. The `reply` (or `error`)
is the bare JSON body of the corresponding SUBC frame. The case and caller
labels are not on the wire. The issuer is `plexus` unless stated. Machine ids
ending in `a` and `b` denote this computer and another computer, respectively.
Accepted records use `issued_at_ms` 1700000000000; the old case uses
1000000000000 and the future case uses 4000000000000.

| Case | Meaning |
| --- | --- |
| `fleet_accepted` | A `"fleet"`-scope revoke queued. Done: retry the same record after a lost reply. |
| `self_accepted` | A revoke scoped to exactly this computer queued. Done: retry the same record after a lost reply. |
| `replay_same` | The first record again, with the same reply. Done: replays are idempotent. |
| `wrong_issuer` | The caller is not the record issuer. Fix the record: set `issuer` to the caller. |
| `wrong_scope` | `computers` names another computer. Fix the record: scope to `"fleet"` or this computer. |
| `future_time` | `issued_at_ms` is more than five minutes ahead. Fix the record: use the current time. |
| `old_time_accepted` | An old `issued_at_ms` is accepted. Done: there is no lower bound. |
| `wrong_kind` | A grant instead of a revoke. Fix the record: send `fleet-revoke/v1`. |
| `unknown_caller` | The caller is not a guard. Do not retry: only the issuer guard may call. |
| `status_queued` | A status read after the first case shows the revoke `queued`. Done: the record is durable and awaits signing. |

## Verify or regenerate

Run the byte-compare test on the Linux build server:

```sh
cargo test --locked -p fed-module --lib fleet_revoke_sign_vectors_match_production
```

To regenerate a copy, set `FLEET_REVOKE_SIGN_VECTOR_OUTPUT` to an output
directory on the build server and run the same test. Published vectors stay
unchanged. A new version needs a new directory, `SHA256SUMS`, and pins in
`test-vectors/scan-vendored-ids.py`.

# Fleet record status v1.1

`cases.json` records `callosum.fleet_record_status` and
`callosum.fleet_record_status_watch` through the production management handler,
carrier and SQLite store, with a synthetic fleet, an in-memory bucket and a test
signer. See [Status for clients](../../docs/push-wire.md#status-for-clients).

The case format and earlier cases are unchanged from [v1](../fleet-record-status-v1/README.md).
The new cases follow a queued local answer through publication and replacement,
and a local revoke from publication through guard delivery and result publication:

| Case | Meaning |
| --- | --- |
| `local_applied_revision_1` | This computer's published `applied` answer carries revision 1 and its signed result time. |
| `local_refused_replaces_applied` | A later guard report replaces the published `applied` answer with `refused` at revision 2. |
| `local_revoke_pending_after_publication` | The revoke is in the hub bucket; the local guard has not reported an answer. |
| `local_revoke_answer_queued` | The guard reported `removed`; the answer is durable but not published. |
| `local_revoke_removed_revision_1` | The published `removed` answer carries revision 1 and its signed result time. |

The test recorder fixes the local report time, so two different revisions can have the
same `result_at_ms`. `revision` orders the answers, not the timestamp.

## Verify or regenerate

Run the byte-compare test on the Linux build server:

```sh
cargo test --locked -p fed-module --lib fleet_carrier_status_vectors_v1_1_match_production
```

To regenerate a copy, set `FLEET_RECORD_STATUS_V1_1_VECTOR_OUTPUT` to an output
directory on the build server and run the same test. Published vectors stay
unchanged. A new version needs a new directory, `SHA256SUMS`, and pins in
`test-vectors/scan-vendored-ids.py`.

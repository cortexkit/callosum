# Fleet record status for guards, version 1

`cases.json` has replies and refusals of `callosum.fleet_record_status` and notices of
`callosum.fleet_record_status_watch` for a guard caller. It is recorded from the production
management handler, status reader and SQLite store, with an in-memory hub bucket and a test
signer for the paired computer's results. See
[Status for clients](../../docs/push-wire.md#status-for-clients).

A caller is a nonce-verified `fleet-guard/v1` module (its launch nonce is proved and its live
catalog registration declares the `fleet-guard/v1` role, the check `callosum.fleet_result_report`
and the key book also use). Connected Devices announces support with `fleet-record-status-guards/v1`
in its own `capabilities.provides`. A guard sees records it issued in full, and everything else as
`{id, digest, known: false}` — the same bytes as an unseen record — in both the read and the watch.

Each entry of `cases` has a `name`, a `caller` label, the `request` body
(`{"method": ..., "params": ...}`), and the bare JSON `reply` or `error` body of the SUBC frame.
`name` and the `caller` label are not on the wire; the request is. `watch` holds:

- `caller` and `request`: the guard's watch and its request body.
- `notices`: every notice the guard's watch sent, in arrival order.
- `approvals_read_between`: an Approvals read of the same three records taken after the other
  issuer's record changed and before the guard's own record changed.

Every name, module id, fleet id, machine id, record id, digest and key is synthetic:

- `sample-guard` is the calling guard (the issuer of its own records), and
  `other-sample-guard` is another guard (the issuer of the other records). Both are registered
  live `fleet-guard/v1` guards on this computer.
- Machine ids are `0000000000000000000000000000000a` (this computer) and
  `0000000000000000000000000000000b` (a paired computer whose fleet-record key is known here).
  `result_at_ms` is fixed at `1700000000012` and the paired computer's signed results carry
  `revision: 7`.

| Case | Caller | Meaning |
| --- | --- | --- |
| `own_applied_on_other` | `sample-guard` | Its own record is `applied` on the paired computer, with that computer's signed `result_at_ms` and `revision`. |
| `own_removed_on_other` | `sample-guard` | Its own record is `removed` there. |
| `own_refused_for_good` | `sample-guard` | `refused` with reason `signature_invalid`, which is for good and follows from the record itself. |
| `own_refused_not_for_good` | `sample-guard` | `refused` with reason `signer_unknown`, which is not for good and follows from that computer's moment. |
| `own_refused_guard_reason` | `sample-guard` | `refused` with reason `issuer_mismatch`, a guard's own reason: it belongs to the guard, and a reader that doesn't know it counts it as not for good. |
| `other_issuer_next_to_unknown` | `sample-guard` | A record of `other-sample-guard` (which Approvals sees as `known: true` and `applied` in `approvals_sees_other_issuer`) sits next to a never-seen id and digest. Both rows are `{id, digest, known: false}` with identical bytes apart from those values. |
| `results_without_containers` | `sample-guard` | Two signed results from the paired computer are verified and held in memory — one with `guard` `sample-guard` and one with `guard` `other-sample-guard` — but neither record's container is held here. The issuer can't be determined from a record, so both rows are `{id, digest, known: false}`. |
| `approvals_sees_other_issuer` | `reserved:cingulate` | Control: Approvals still sees the other issuer's record and the guard's own record in full (`known: true`). |
| `approvals_results_without_containers` | `reserved:cingulate` | Control: Approvals also gets `known: false` for results without any record held here. |
| `direct_sees_other_issuer` | `direct` | Control: the direct caller also still sees another issuer's record in full. |
| `other_guard_sees_only_its_own` | `other-sample-guard` | Symmetric guard: `other-sample-guard` gets its own record in full and `sample-guard`'s record as `known: false`. |
| `over_64_records` | `sample-guard` | 65 lookups are refused with `fed_bad_request`; the same test checks that 64 are accepted. |
| `watch` | `sample-guard` | See below. |

In `watch`, the guard watches three records: its own grant (`unconfirmed` on the paired computer
at first), another issuer's grant (`known: false` for it), and a never-seen record.

1. `notices[0]` is the initial status: its own record in full and the other two rows as
   `{id, digest, known: false}`.
2. A signed result from the paired computer makes the other issuer's record `applied` there. In
   the recording test, an Approvals watch on the same three lookups gets a notice for this change
   (`approvals_read_between` shows the same thing in a read). The guard's watch sends **no
   notice**, its rows stay unchanged, and a unary read by the guard right after is byte for byte
   equal to `notices[0]`.
3. A later signed result makes the guard's own record `removed` on the paired computer. The
   guard's watch now sends `notices[1]`: only its own record's target changed; the other issuer's
   row and the never-seen row are unchanged `{id, digest, known: false}` rows.

`SHA256SUMS` holds the SHA-256 digests of `README.md` and `cases.json`, and
`test-vectors/scan-vendored-ids.py` records the SHA-256 digests of all three files, refusing
the scan if any of them changes.

## Verify or regenerate

Run on the Linux build server with `CARGO_PROFILE_DEV_DEBUG=line-tables-only` set in the
environment (that setting keeps `fed-runtime` test compilation's memory use low):

```sh
cargo test --locked -p fed-runtime --lib fleet_status_for_guards_vectors_match_production
```

To generate a copy outside this folder, set `FLEET_STATUS_FOR_GUARDS_VECTOR_OUTPUT` to an output
directory and run the same test; it writes `cases.json` there. Published files never change; a
change is a new version of this folder with its own `SHA256SUMS` and pins in
`test-vectors/scan-vendored-ids.py`.

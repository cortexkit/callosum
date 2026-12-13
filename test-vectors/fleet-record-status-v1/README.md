# Fleet record status v1

`cases.json` records `callosum.fleet_record_status` and
`callosum.fleet_record_status_watch` from the production management handler,
status reader, and SQLite store with a synthetic fleet and an in-memory bucket.
See [Status for clients](../../docs/push-wire.md#status-for-clients).

Each case has a `caller` label and a `request` body. The `reply` (or `error`)
is the bare JSON body of the corresponding SUBC frame. The watch's `notices`
are bare bodies in arrival order. The case and watch labels are not on the wire.
Machine IDs ending in `a`, `b`, `c`, and `d` denote this computer, a paired
computer with a known key, an unpaired computer, and a paired computer without
a fleet-record key, respectively.

| Case | Meaning |
| --- | --- |
| `unknown` | An unseen id and digest return `known: false` without targets. |
| `pending` | The grant was delivered here and there is no local guard answer yet. |
| `queued_answer` | The local guard answered `applied`; its answer is durable but not published. |
| `verified_applied` | The paired computer's `applied` answer carries its signed revision and time, not an assertion that it is current. |
| `unconfirmed` | The paired computer's key is known, but its result slot has no valid answer for the record. |
| `unverifiable_not_paired` | No authenticated key is available because the target is unpaired. |
| `unverifiable_key_unknown` | No authenticated key is available because the paired target has not announced a fleet-record key. |
| `waiting_signer_unknown` | Delivery is waiting for the signer's key. |
| `waiting_guard_unavailable` | Delivery is waiting for the local issuer guard to be available. |
| `verified_refused` | The paired computer's guard refused the record and supplied a reason. |
| `verified_superseded` | The paired computer's guard reported a superseded setting and named its replacement. |
| `verified_removed` | The paired computer's guard reported removal. |
| `fleet_no_member_view` | `targets_complete: false`; without a member view or verified remote results, only this computer appears. |
| `fleet_fresh_member_view` | `targets_complete: true`; the fresh authenticated member view supplies the target list. |
| `queued_revoke` | The local revoke is durable but not published. |
| `too_many_records` | More than 64 lookups return `fed_bad_request`. |
| `bad_id` | A record id that is not 32 lowercase hex digits returns `fed_bad_request`. |
| `bad_digest` | A digest that is not 64 lowercase hex digits returns `fed_bad_request`. |
| `unauthorized_caller` | A caller other than `reserved:cingulate` or the direct caller receives `fed_not_authorized`. |
| `watch` | The direct caller sees `pending` initially and `queued` after the guard reports. |

This carrier does not publish this computer's answers yet, so its reported
answer stays `queued`. Publication states for this computer will appear in a
later sample version once the carrier publishes. The verified answers in this
set are signed results from the paired computer, read from the bucket.

## Verify or regenerate

Run the byte-compare test on the Linux build server:

```sh
cargo test --locked -p fed-module --lib fleet_record_status_vectors_match_production
```

To regenerate a copy, set `FLEET_RECORD_STATUS_VECTOR_OUTPUT` to an output
directory on the build server and run the same test. Published vectors stay
unchanged. A new version needs a new directory, `SHA256SUMS`, and pins in
`test-vectors/scan-vendored-ids.py`.

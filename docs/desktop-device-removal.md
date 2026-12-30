# Desktop device removal (`device-removal-other/v1`)

These local management calls let Alfonso Desktop remove **another** device on the
computer's current account. They are never federated, even if a peer's exposure
configuration lists them. The daemon must stamp a live local direct route as
`alfonso-desktop`.
Being a direct caller alone is not enough. On Linux and Windows only an app that
the person trusted and the daemon opened itself gets the stamp
(`ck app open alfonso-desktop`), not one that was started directly. There is no
fallback. The app can reconnect on a new stamped route and read the same operation.

The local module manifest lists `device-removal-other/v1` only in builds where
the feature is enabled. It does not report whether the account service supports removal.
The four operations remain registered even when the feature is not advertised:
existing operations can still be read or cancelled. No setting enables the
feature. A new start also checks the configured service for `removals-other`;
there is no fallback to older removal routes.

## Calls

Send `{ "method": "callosum.…", "params": { … } }`. Only the listed parameters
are accepted. Choose a random operation `id` of 32 lowercase hex characters
before starting and retain it across retries. `target_fingerprint` is the
32-character lowercase hex fingerprint of the target's rendezvous key.

| Method | Params | Effect |
| --- | --- | --- |
| `callosum.device_removal_other_start` | `id`, `target_fingerprint`, `kind`, `method` | Start verification for a `computer` or `phone`. Supported sign-in methods are `github`, `passkey`, `apple`, `email` and `google`. Repeating the same id and input reads the existing operation if it has already been claimed. The first call can return `browser` when accepted or `cancelled` when cancelled while starting. |
| `callosum.device_removal_other_state` | `id` | Read the current state without triggering a request or signature. |
| `callosum.device_removal_other_confirm` | `id`, `review` | On the person's press, echo the current opaque review string. A successful reservation returns `confirming` without waiting for a signature or service reply. Any new review needs a new press. |
| `callosum.device_removal_other_cancel` | `id` | Cancel a claimed `starting` operation or one in `browser` or `review`. If it can no longer be cancelled, return its actual state. |

`callosum.device_removal_cancel` is the separate operation for cancelling a
pending device-removal card. Its arguments do not work here, and these arguments
do not work there.

## State replies

Each reply has `id`, `target_fingerprint`, `kind` and `state`. Deadlines
(`expires_at_ms`) are Unix milliseconds, as an integer. In the table, **set**
means `scope`, `entries` and `last_approver_warning: true` if applicable. Fields
not listed for a reply are absent, not `null`. An unfinished state may also
include `update_required: true` while the service requires a newer program for
a request of that operation.

| State | Additional fields |
| --- | --- |
| `starting`, `cancelled`, `expired` | None |
| `browser`, waiting for callback | Flow `expires_at_ms`, `comparison_phrase`, set. `approval_url` only when available with the listener bound. The authorized app opens it on the person's press. Treat the full URL as secret. |
| `browser`, callback accepted, proof step not stored | `callback_received: true`, completion `expires_at_ms` (which can shorten), set |
| `browser`, proof step stored | `callback_received: true`, decision `expires_at_ms`, set |
| `review`, with a current challenge | `review`, decision `expires_at_ms`, set |
| `review`, without a current challenge | Decision `expires_at_ms`. Can be cancelled but not confirmed. |
| `confirming` | Decision `expires_at_ms`, set |
| `removing` | Set |
| `retiring` | `scope`, `entries`, `removal_id`; may include `target_absent: true` |
| `removed` | `scope`, `entries`, `removal_id` |
| `unconfirmed` | Set as reviewed; may include `target_absent: true` |
| `refused` | `reason`; `retry_after_ms` only for `rate_limited` and only when the service named a wait |

`retiring` is a terminal decision; later cleanup may advance it to `removed`.
`unconfirmed` means the service outcome could not be established. Target absence
is informational and is never proof of a removal. Neither state blocks a new
start for the target. Finished operations are retained for 30 days from the
original finish, including when `retiring` advances to `removed`.

The **closed list** of `refused` reasons is: `restart_required`,
`target_changed`, `account_changed`, `rate_limited`, `service_refused`.

### Scope and entries

`scope` is `account` for a phone or a paired computer with a machine entry, and
`entry` for a computer without a machine entry. It does not depend on the number
of linked entries. `entries` is an ordered list of 1–51 objects with `roster`,
`device_id`, `kind` and, where available, a display-safe `name`:

1. The requested rendezvous device (32-byte key as lowercase hex), with its
   bound `computer` or `phone` kind and name.
2. The paired computer's `machine` entry, if any, with a canonical 26-character
   ULID (uppercase Crockford Base32), `kind: "computer"` and no name.
3. Up to 49 more `rendezvous` entries for linked apps, in strictly ascending
   order of device id. There are at most 50 rendezvous entries in total.

Each id is canonical, appears once, and is not this computer's id. A linked row
not on the current list, or superseded there, has kind `connection` and no name.
A current row with no platform label or an empty label has kind `connection`
and may have a name. Otherwise labels exactly `ios` and `android` give kind
`phone`; any other nonempty label gives kind `computer`. Review entries and
their names and kinds are fixed for the review value. A missing warning is not
proof that another approver will remain.

## Errors

- `fed_not_authorized`: not a live, stamped Alfonso Desktop route. Caller policy
  is checked before interpreting params.
- `fed_bad_request`: invalid parameter shape. A string that is not a supported
  start method gives `unsupported_method` instead, after the earlier start checks.
- `fed_operation_failed`: has `detail: { "reason": "…" }`, with additional
  fields only where documented below. An unreadable or unopened store or
  credential gives `unavailable`, with no information about any operation.

The **closed list** of start error reasons is `unavailable`, `not_enrolled`,
`id_conflict`, `unsupported_method`, `account_list_unavailable`, `target_is_self`,
`not_in_account`, `target_uncertain`, `removal_in_progress`. A stale list yields
`account_list_unavailable`; a paired phone absent from a complete, current list
yields `not_in_account`. `removal_in_progress` has `detail.id` for the existing
operation. `unavailable` can include `detail.update_required: true` for a service
upgrade requirement, or `detail.retry_after_ms` for a service-specified wait.

State, confirm and cancel return the identical `not_found` detail for an
unknown or purged id, an id owned by another account or app, or while signed out.
An operation is readable again when its account returns. For a known id,
confirm checks the build switch first, then returns the actual state if not in
`review`. A missing current review or a nonmatching review value gives
`review_changed`. If the current review matches but the vault or account list
cannot be used, confirm returns `unavailable` without reserving anything.

`retry_after_ms` is the **remaining duration** in milliseconds at reply time,
not an absolute timestamp. It is `0` once the service's wait has elapsed and is
absent when the service did not name a wait.

## Reply samples

The [reply vectors](../crates/fed-module/tests/vectors/desktop-device-removal-v1.json)
and [SHA-256 digest](../crates/fed-module/tests/vectors/desktop-device-removal-v1.sha256)
are generated from the module's replies with invented values and an offline
service. They are not a recording of a live removal. To regenerate from the
workspace root on Linux:

```sh
DESKTOP_DEVICE_REMOVAL_V1_VECTOR_OUTPUT=target/desktop-removal-vectors \
  cargo test --locked -p fed-module --bin ck-callosum desktop_removal_vectors_match_production
```

Copy the two generated files from `target/desktop-removal-vectors/` to
`crates/fed-module/tests/vectors/` and rerun the test without the output variable
to compare the published bytes and digest. `desktop_removal_vectors_match_the_documented_field_table`
checks the published fields separately.

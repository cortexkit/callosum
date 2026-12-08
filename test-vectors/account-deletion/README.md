# Account-deletion wire samples

Each JSON file is recorded in the Workers runtime by its worker's
`test/account-deletion-samples.test.ts`. HTTP cases contain the request method,
path, headers and body, then the response status, selected headers and exact body
text. A `null` request body means no body; an empty response body is `""`.
WebSocket cases contain the exact JSON text sent on the connection. The signed
frames include the test public key used to verify the envelope.

All accounts, credentials, codes and signatures are test fixtures. Rendezvous
request examples replace sealed bearer credentials and challenge responses
with placeholders; their responses are unedited. Do not send these requests
to a live service. `CF-Connecting-IP` and `x-dev-enroll-secret` in the recorded
requests are headers of the test rig; a client sends neither.

## Account and rendezvous

- [`account.json`](account.json) has the completed deletion sign-in replies on
  poll and verify; the flow does not return tokens through a local browser
  callback. It also has the deletion POST outcomes and refusals, the
  person and computer read/cancel replies, and the pending/deleted refusals for
  account operations, computer token exchange, and relay permits. The 429
  includes `Retry-After`, and the computer cancel request body is `{}`.
- The computer inbox is recorded twice from the same state. With
  `?accept=account-deletion-v1` it includes an ordinary approval notice, the
  deletion pending notice with its hold and provisional time, and the cancelled
  follow-up. Without the parameter it contains only the ordinary notice.
- [`rendezvous.json`](rendezvous.json) has the device read/cancel replies, both
  signed deletion frames and the device's accepted receipt, the 409 enrollment
  and pair replies, and the 403 replies for control connect, renewal, and
  enrollment. The pending frame carries the hold and provisional time.

A device or computer still waiting for approval has no credential its deletion
read and cancel routes accept, so those routes do not return `device_pending`.

## Catalog

[`catalog.json`](catalog.json) shows `409 account_deletion_pending` and
`403 account_deleted` at claim completion. Both use the catalog's own envelope,
`{"error":{"code":"…","message":"…","detail":{}}}`, not the flat error body
used by the other services.

A GitHub claim start for a name with no owner returns 201; the outcome is known
only after the GitHub step. The same GitHub user first hits the storage limit
because the old name's retained bytes would exceed the new account's cap. The
callback returns an empty 303 with `result=refused&reason=storage_limit` in
`Location`, and the poll gives `{"state":"refused","reason":"storage_limit"}`.
The next claim fits and ends with `state: "claimed"`. That reclaimed name
rejects `keys/first` with `409 action_not_allowed`; `keys/recover` with a
`recover_key` attestation succeeds with 201. The scope read shows both revoked
old keys with closed validity windows and the recovery key with an open window.
None of these cases change the pinned catalog claim vectors.

## Runners

[`runners.json`](runners.json) records two signed heartbeats. The first names no
subjects and gets an open erasure order in `closed_subjects`. The second sends
`closed_gone` to confirm that the host has removed the subject's data. Its reply
still names the subject: the broker names an open order to every server until it
has answered the account service `erased`.

## Re-recording

From the repository root on Linux after installing dependencies:

```sh
for worker in account rendezvous catalog runners; do
  (
    cd "workers/$worker" &&
    node ../../scripts/ensure-types.mjs &&
    VITE_RECORD_ACCOUNT_DELETION_SAMPLES=1 bun run vitest run --max-workers=1 --no-isolate test/account-deletion-samples.test.ts
  ) || exit 1
done
cd test-vectors/account-deletion
for file in account.json catalog.json rendezvous.json runners.json; do
  mv "$file.recorded" "$file" || exit 1
done
sha256sum account.json catalog.json rendezvous.json runners.json > SHA256SUMS
```

When recording on the build server, return the `.recorded` files and run the
last two steps locally. Without the recording flag each test compares new
recordings against the stored bytes and checks its file's digest in `SHA256SUMS`.

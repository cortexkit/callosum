# Naming the computer that hosts an app

`routes.json` captures responses from the rendezvous and account workers running
with fixed clocks and invented accounts and credentials. It covers the host
statement and its refusals, a phone's signed removal, the app's tombstone and
socket close, and authentication failures for revoked and expired app tokens.
`ck-*` headers in the samples are HTTP metadata, not extra JSON members.

- Removing a standalone computer and its hosted app returns `scope: "entry"`.
- A paired computer and its two hosted apps leave together, with apps sorted by device id.

From `workers/rendezvous`, run `bun run vitest run --config test/device-host.config.mjs`
to compare the samples byte for byte. Set `UPDATE_DEVICE_HOST_VECTORS=1` for the
same command to regenerate the JSON and its `SHA256SUMS` from the worker replies.

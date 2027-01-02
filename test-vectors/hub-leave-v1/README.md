# Cancel an unfinished join, version 1

`cases.json` shows `callosum.hub_leave`, the bus-facing `callosum.hub_read`,
and the peer hello while detached. The [wire contract](../../docs/push-wire.md)
describes the local operations; the [peer contract](../../docs/fed-wire.md)
describes the hello.

Each named local case has the operation, request `params`, and the handler's
`reply` or `error` body. The caller is Direct for a leave unless stated, and
`reserved:ckbus` for a hub read. `prompt` is the English question, when asked.
`provider_calls` shows requests to the scripted bus and Fonsos and Projects.
Real leave keys are random; the samples replace them with
`0123456789abcdef0123456789abcdef`. Names and identities are synthetic.
Activation is on except where `activation` is explicitly `false`.

The leave's success body is empty. A pending leave is not a successful leave:
it must be resumed until finalization is saved. Handle refusals by code and
documented detail, not by message text.

On Linux, compare published bytes with the output of the production paths:

```sh
cargo test --locked -p fed-runtime --lib hub_leave_vectors_production_matches_published_samples
```

To generate into a new output directory at the checkout root:

```sh
HUB_CAMPAIGN_VECTOR_OUTPUT=../../hub-campaign-vector-output cargo test --locked -p fed-runtime --lib hub_leave_vectors_production_matches_published_samples
```

`SHA256SUMS` records the JSON and README digests, and
`test-vectors/scan-vendored-ids.py` pins all three files. Publish changed samples
under a new version instead of editing a published one.

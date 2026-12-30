# Hub choice samples, version 5

`cases.json` shows `callosum.hub_set` with target admission, including refusal
precedence, `clear`, and confirmed rejoin. [Version 4](../hub-set-v4/README.md)
still describes the legacy path. The current rules are in the
[wire contract](../../docs/push-wire.md).

Each named case has the operation, request `params`, and the production
handler's `reply` or `error` body. A question, when asked, appears as `prompt`.
`agents_and_projects` shows calls to the scripted provider; the request key in
each call is replaced with `0123456789abcdef0123456789abcdef`.
Activation is on except where `activation` is explicitly `false`.
All identities and names are synthetic. Handle errors by code and documented
detail, not by message text.

On Linux, compare these samples and [hub-move-v2](../hub-move-v2/README.md)
with the current handlers:

```sh
cargo test --locked -p fed-runtime --lib hub_selection_vectors_active_and_detached_match_published_samples
```

To generate both into a new output directory at the checkout root:

```sh
HUB_CAMPAIGN_VECTOR_OUTPUT=../../hub-campaign-vector-output cargo test --locked -p fed-runtime --lib hub_selection_vectors_active_and_detached_match_published_samples
```

`SHA256SUMS` records the JSON and README digests, and
`test-vectors/scan-vendored-ids.py` pins all three files. Publish changed samples
under a new version instead of editing a published one.

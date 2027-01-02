# Starting this computer's own shared state

`cases.json` shows `callosum.hub_move` and `callosum.hub_set` choosing this
computer when it no longer has other paired computers, and `callosum.hub_leave`
cancelling an unfinished join when the computer never had a main computer of its
own. The [wire contract](../../docs/push-wire.md) specifies both paths.

The samples include questions, caller replies, and calls to Fonsos and Projects
and ck-bus. An admitted move uses a random key; the samples substitute
`0123456789abcdef0123456789abcdef`. A disconnected peer that is still paired
does not start its own shared state. A pairing before the commit refuses the
change. Without `hub-own-lists/v1`, both calls keep their earlier behavior.

Check the samples against the production handlers on Linux:

```sh
cargo test --locked -p fed-runtime --lib hub_own_lists_vectors_production_matches_pretag_samples
```

Generate fresh samples into a new directory at the checkout root:

```sh
HUB_CAMPAIGN_VECTOR_OUTPUT=../../hub-campaign-vector-output cargo test --locked -p fed-runtime --lib hub_own_lists_vectors_production_matches_pretag_samples
```

`SHA256SUMS` records the JSON and README digests, and `test-vectors/scan-vendored-ids.py`
pins the whole set.

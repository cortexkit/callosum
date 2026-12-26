# Hub conflict and discovery examples (v1.3)

`cases-v1.3.json` contains three complete `callosum.devices_read` replies. A
`callosum.devices_watch` notice uses the same shape. Studio is paired here, but
the stored choice is Workshop and no hub is usable here. The reason is new:

- `never_paired`: this computer learned the choice from Studio and has no
  record of a pairing with Workshop that ended here.
- `unpaired`: this computer was paired with Workshop and unpaired it here.
- `removed`: Workshop was then removed from the account. An account removal
  that still counts takes precedence over a local unpairing.

The keys and names are illustrative. The [earlier samples](../hub-conflicts-v1/README.md)
are unchanged. To compare these samples with the production inventory read:

```sh
cargo test --locked -p fed-runtime --lib hub_conflict_vectors_production_matches_published_samples
```

Set `HUB_CONFLICT_VECTOR_OUTPUT` to a scratch directory to write the sample
instead of comparing it. `SHA256SUMS` records the digests of the README and
cases. Publish changed samples under a new version rather than editing a
released corpus.

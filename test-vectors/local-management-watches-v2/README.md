# Local management watch notice sequences (v2)

Compared with [`local-management-watches-v1`](../local-management-watches-v1/README.md),
each `callosum.pairing_candidates_watch` notice includes `automatic_shares`,
matching the read reply. This sequence has no live sharing declarations, so the
list is empty. The `callosum.device_approvals_watch` sequence is unchanged from v1
in `local-management-watches-vectors-v2.0`.

From `local-management-watches-vectors-v2.1`, join cards in the
`callosum.device_approvals_watch` notices no longer carry `fingerprint`: the
12-digit code is derived from it, so a local program reading the card could answer
without a person comparing codes. Removal cards keep it. A client recognises its
own join by `id`.

The production vector test generates `cases.json` and `SHA256SUMS`. To regenerate
on the Linux build server without writing tracked files, set
`UPDATE_MANAGEMENT_WATCH_VECTORS=1` and `MANAGEMENT_WATCH_VECTOR_OUTPUT_DIR` to an
untracked output directory, then run:

```sh
cargo test --locked -p fed-module --lib management_watch::tests::published_management_watch_vectors_match_production
```

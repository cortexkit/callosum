# Local management watch notice sequences (v2)

Compared with [`local-management-watches-v1`](../local-management-watches-v1/README.md),
each `callosum.pairing_candidates_watch` notice includes `automatic_shares`,
matching the read reply. This sequence has no live sharing declarations, so the
list is empty. The `callosum.device_approvals_watch` sequence is unchanged.

The production vector test generates `cases.json` and `SHA256SUMS`. To regenerate
on the Linux build server without writing tracked files, set
`UPDATE_MANAGEMENT_WATCH_VECTORS=1` and `MANAGEMENT_WATCH_VECTOR_OUTPUT_DIR` to an
untracked output directory, then run:

```sh
cargo test --locked -p fed-module --lib management_watch::tests::published_management_watch_vectors_match_production
```

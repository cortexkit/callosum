# Local management watch notice sequences (v3)

Each `callosum.device_approvals_watch` notice matches the approval read reply:
approval cards now carry the non-secret `revision` a client can echo in an
answer. The pairing-candidates notice is unchanged from the
[v2 samples](../local-management-watches-v2/README.md).

Generate on Linux from the repository root:

```sh
UPDATE_MANAGEMENT_WATCH_VECTORS=1 cargo test --locked -p fed-module --lib management_watch::tests::published_management_watch_vectors_match_production -- --exact
```

Without the variable the same test verifies the exact notice bytes and their
checksums. Do not regenerate published versions in place.

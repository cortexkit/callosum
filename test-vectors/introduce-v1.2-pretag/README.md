# Introductions between computers, version 1.2 (pretag)

These samples extend [version 1.1](../introduce-v1.1/README.md) for introductions
from an addition with a code. This set is for the protocol before the release
tag. The production code of Connected Devices makes both JSON files. The keys,
machine ids, times and names are synthetic.

## `frames.json`

`feature` is the hello feature required by all the introduction frames. The
`introduce_open_added` sample additionally needs `added_feature` in both hellos.
Without that feature the sender uses the ordinary `introduce_open`. Neither form
has a body. The headers are closed: `added` is absent or the JSON boolean `true`,
never `false` or a string. See [fed-wire §3.12](../../docs/fed-wire.md#312-introductions-between-computers).

## `operations.json`

The local operations have the same shapes as in version 1.1. The samples show
the current wording and the permissions of a pairing from an ordinary
introduction, without an addition with a code.

## Regenerate

From the repository root, on a writable output path:

```sh
mkdir -p vector-generation
INTRODUCE_VECTOR_OUTPUT_DIR="$PWD/vector-generation" cargo test --locked -p fed-runtime --lib introduce_vectors_match_production
```

Without the variable the test compares its output with the files here.

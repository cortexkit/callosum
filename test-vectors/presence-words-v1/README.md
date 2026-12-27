# Presence request display words, before feature announcement

`cases.json` shows notice bodies from the production presence watch with
`presence-words-v1` enabled for the test. Connected Devices does not announce
the feature yet. The frames, device keys, names, and times are test data.

- `words_watch` opts in to display words, any-device requests, and full reviews.
  Its notices are listed by request ID: a targeted request, an any-device
  request, a targeted full review, an any-device full review, a targeted
  request whose malformed phrase is recorded in `malformed_words`, and one more
  targeted request. The any-device request carries a phrase owned by
  `prefrontal`; the other valid phrases are owned by `callosum`. The live
  notices and replays match in this example. The end of the targeted request
  does not carry a phrase.
- The first and the last of these requests carry real questions of Connected
  Devices, one with the name of a computer and one without values: their
  `summary` is the English of their phrase, letter for letter. The other codes
  are made up, so an app shows `summary` for them.
- `plain_watch` shows the same requests on a watch that did not opt in to
  `words`. The optional phrase changes neither `summary` nor any signed input.

An app displays a localized sentence only when its English rendering of the
phrase matches `summary` exactly. Otherwise it displays `summary`.

Verify the production comparison with:

```sh
CARGO_PROFILE_DEV_DEBUG=line-tables-only cargo test --locked -p fed-runtime --lib presence_words_vectors_match_production
```

To regenerate into a scratch directory, set `PRESENCE_WORDS_VECTOR_OUTPUT` to
its absolute path when running the comparison.

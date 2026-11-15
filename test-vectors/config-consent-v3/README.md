# Config consent v3

These samples are generated from callosum's production consent mapping and
statement verifier. All identities, plans and keys are invented. The signing
key is public test material, never a real phone key. Published v2 bytes remain
unchanged in `config-consent-v2/`.

## Signed statement

Sign RFC 8785 (JCS) canonical JSON as exact bytes with DER ECDSA P-256
(SHA-256 inside). Exactly these members are required, every value a string:

| Member | Value |
| --- | --- |
| `v` | `ck-config-consent/v3` |
| `computer` | computer static public key, 64 lowercase hex |
| `device_fingerprint` | phone peer fingerprint, 32 lowercase hex |
| `pairing_id` | current pairing from a key operation's reply |
| `elicitation_id` | id of the rendered card |
| `round` | canonical decimal reopen count, matching `consent.answer.expectedRound` |
| `plan_digest` | daemon plan digest from the card |
| `base_revision` | decimal revision from the card |
| `decision` | `approved` or `declined` |
| `issued_at_ms` | canonical decimal Unix milliseconds |

Rounds are **zero-based**. An absent card `round` means `"0"`; a present JSON
integer `round: n` means the signed string `"n"`. Cingulate's published
`config-plan-v2/phone-get.json:9-12` starts the initial card without a round;
`phone-reopened.json:64` carries `round: 1` and
`second-answer.json:9` requires `expectedRound: 1` for that first reopen.
`stale-round.json:14-18` refuses an initial-round answer with `currentRound: 1`.
The initial card and first reopen therefore sign different round values.

Callosum checks `parse`, `computer`, `binding`, `round`, `device`, `key`,
`signature`, `time`, and `decision`, in that order. `round` compares the signed
count with the answered requester record returned by `consent.await`; a
mismatch reports `plan` to `consent.report_unverified`, reopening the card.
Malformed decimal strings and all v1/v2 statements fail `parse` (report code
`signature`). Other report codes remain `plan`, `key`, `signature`, `time`,
and `decision`. The time window allows 30 seconds of skew around the original
card lifetime. `statements.json` includes initial and round-2 approvals and a
round-mismatch refusal. Each case's `card_round` is the verifier's expected
decimal round, not the answer sequence.

`key-operations.json` comes from the real status/register handlers. Only its
vector version changes: operation request/reply payloads are identical to v2.
Neither operation needs to return a card round; that belongs to the card.

## Phone filing examples

`filings.json` contains exact `consent.request` params from production
`filing_params` over daemon-shaped inputs, alongside each input `daemon_plan`:
one plain change, every typed section, program-only, layer-file-only, rollback, and an unknown
transition. Inputs use recorded values, path-tagged policies, map-keyed program
inputs, and the daemon's map of module transitions. Commit material (`previous`,
`snapshot`, `reviewed_programs`, `rollback_programs`) binds the daemon plan digest
but never appears in the card.

An unknown transition is not sent in typed `apply.modules`: the complete daemon
module entry stays under
`other_sections.apply_plan.module_transitions.<module_id>`. Required typed `apply`
remains present. The phone must keep cards with any `other_sections` Decline-only.
Unknown policy rows remain an array under `other_sections.policy_changes`.
The daemon's `next_supervision` maps to typed `next_start`: its policy inputs
remain pending until the next supervision starts. `route_rebind` has no typed
phone equivalent and stays in `other_sections`, Decline-only.

Conformance tests use Cingulate tag `config-plan-vectors-v2`, commit
`8db69f272990fbc42013c4037c971461085e0c5a`, vendored byte-for-byte in
`config-plan-v2/`. Positive typed card bodies match after substituting the real
request digest and revision; callosum retains its own private binding. Three
sample-only differences are explicit: `filing.json` uses a raw policy object
where the daemon's `Vec<Value>` necessarily produces an array; the rejected
`unknown-transition.json` supplies an invalid typed transition, which callosum
instead files raw; and the daemon has not yet emitted `layer_file` rows, so its
test input follows the published `layer-file-only.json` facts. An optional
declaration `reason` is passed through when present, omitted when absent.

## Regeneration

Run on the Linux build server with four cores and `--locked`. Set
`CONFIG_CONSENT_VECTOR_OUTPUT_DIR` to an absolute untracked output directory
for read-only build checkouts and return the generated JSON and SHA256SUMS.
Run these commands in order (the last consumes the preceding outputs):

```sh
UPDATE_CONFIG_CONSENT_VECTORS=1 cargo test --locked -p fed-module --lib consent_key::tests::vectors_match_production
UPDATE_CONFIG_CONSENT_VECTORS=1 cargo test --locked -p fed-module --lib config_consent::tests::filing_vectors_match_production
UPDATE_CONFIG_CONSENT_VECTORS=1 cargo test --locked -p fed-module --lib consent_statement::tests::vectors_match_production
```

Without the update variable, these tests compare the published bytes and
SHA256SUMS. The config-consent-v2 and config-plan-v2 checksums are separately
verified, preserving the older published corpus.

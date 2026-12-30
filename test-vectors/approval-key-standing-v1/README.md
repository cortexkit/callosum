# Whether an approval key counts, version 1

`cases.json` holds complete replies of the two standing queries, available
from 0.1.13:

- `paired`: `callosum.approval_key_standing {}`, asked by a paired phone or app.
- `local`: `callosum.local_approval_key_standing {}`, asked by Alfonso on this
  computer.

| Case | The CortexKit service on this computer |
| --- | --- |
| `counts` | counts approvals with this key |
| `waits` | still needs a person's yes for this key |
| `not_listed` | doesn't have the key, for example after a person's no |
| `not_known` | couldn't say: too old, no answer in time, or unavailable |
| `no_key` | wasn't asked, because no key is registered |

`no_key` omits `fingerprint`; every other case includes the registered key's
fingerprint. The keys are synthetic. `docs/fed-wire.md` §8.3 says what an app
does with each value. The tests `paired_approval_key_standing_vectors_match_production`
and `local_approval_key_standing_vectors_match_production` in
`crates/fed-runtime` compare the production replies with this file.

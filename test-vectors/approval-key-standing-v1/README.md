# Whether an approval key counts, version 1

`cases.json` holds complete replies of the two status operations for a device's
approval key, with the member `approving` that they have from 0.1.13:

- `paired`: `callosum.consent_key_status {}`, asked by a paired phone or app.
- `local`: `callosum.local_approval_key_status {}`, asked by Alfonso on this
  computer.

| Case | The CortexKit service on this computer |
| --- | --- |
| `counts` | counts approvals with this key |
| `waits` | still needs a person's yes for this key |
| `not_listed` | doesn't have the key, for example after a person's no |
| `not_known` | is older or didn't answer in time; the member is absent |
| `no_key` | wasn't asked, because no key is registered |

`docs/fed-wire.md` §8.3 says what an app does with each value. All keys, ids and
times are synthetic. The tests `a_status_says_whether_the_service_counts_the_key`
and `the_local_status_says_whether_the_service_counts_the_key` in
`crates/fed-runtime` compare the production replies with this file.

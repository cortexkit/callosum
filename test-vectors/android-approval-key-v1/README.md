# Android approval key vectors, version 1

What an Android phone sends to register its approval key, and every answer
(fed-wire §8.3; push-wire, `callosum.consent_key_register`). `cases.json` comes
from Callosum's production code. Its cases run one after the other, on one
computer with one phone whose Android proof is accepted:

- `status_none`, `registered`, `same_key_again` and `replaced` have the answers
  that an iPhone gets, too.
- `no_chain` is the registration of an iPhone, sent by an Android phone.
- each `refused_...` case has one thing wrong with the certificates.
  `refused_never_asks`, `refused_asks_only_in_software`,
  `refused_asks_once_for_a_time_window` and `refused_time_window_in_software` are
  the ways in which a key can fail to ask the person before every use.
- `no_list` is a genuine key on a computer whose copy of Google's list is older
  than 7 days.
- `status_after_the_refusals` shows that the key from `replaced` is still there.

`challenge` is the attestation challenge of this phone's key, computed from
`phone_static_key_hex`. It is the same for every computer.

Everything is made up. The app is `io.example.phone` with a signing certificate
digest of 32 times `d1`, and the chains end in a root that was made for these
tests. A released Callosum refuses them as `not_hardware`. The private keys
behind the certificates are 32 equal bytes, so nobody may use them for anything
else. The certificates of the genuine cases aren't valid today, which doesn't
matter for an approval key. `fleet_since_ms` is a fixed value here. The order of
members doesn't matter.

The test that compares this file with production code is:

```sh
cargo test --locked -p fed-module --lib -- android_approval_key_vectors
```

To generate a new one outside this folder, set
`WRITE_ANDROID_APPROVAL_KEY_VECTORS` to its absolute path. Published files never
change; a change is a new version of this folder. `SHA256SUMS` covers this README
and `cases.json`, and `test-vectors/scan-vendored-ids.py` pins all of them.
